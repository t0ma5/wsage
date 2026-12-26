import { describe, expect, it } from "vitest";
import { Encrypter, armor, generateHybridIdentity, generateX25519Identity, identityToRecipient } from "age-encryption";
import {
  armoredHead,
  decodeText,
  methodMismatch,
  needsUnsupportedKey,
  describeHeader,
  formatSize,
  friendlyError,
  generatePassphrase,
  inspectHeader,
  keyFile,
  mixProblem,
  nameCandidates,
  outputName,
  parseIdentities,
  parseRecipients,
  publicLinesOnly,
  sniff,
} from "../src/age-util";

const enc = (s: string) => new TextEncoder().encode(s);

describe("sniff", () => {
  it("recognises binary, armored and plain files", async () => {
    const e = new Encrypter();
    e.setScryptWorkFactor(4);
    e.setPassphrase("x");
    const bin = await e.encrypt("hi");
    expect(sniff(bin)).toBe("age");
    expect(sniff(enc("\r\n  " + armor.encode(bin)))).toBe("armored");
    expect(sniff(enc("hello"))).toBe("plain");
    expect(sniff(new Uint8Array())).toBe("plain");
    // PowerShell 5.1 ">" writes UTF-16 LE with a BOM; a UTF-8 BOM is also fine.
    const a = armor.encode(bin);
    const u16 = new Uint8Array(2 + a.length * 2);
    u16.set([0xff, 0xfe]);
    for (let i = 0; i < a.length; i++) u16[2 + i * 2] = a.charCodeAt(i);
    expect(sniff(u16)).toBe("armored");
    expect(decodeText(u16)).toBe(a);
    expect(sniff(new Uint8Array([0xef, 0xbb, 0xbf, ...enc(a)]))).toBe("armored");
  });
});

describe("inspectHeader", () => {
  it("reports passphrase, classic and post-quantum recipients", async () => {
    const p = new Encrypter();
    p.setScryptWorkFactor(4);
    p.setPassphrase("x");
    const pass = inspectHeader(await p.encrypt("hi"))!;
    expect(pass.passphrase).toBe(true);
    expect(describeHeader(pass)).toBe("passphrase");

    const k = new Encrypter();
    k.addRecipient(await identityToRecipient(await generateX25519Identity()));
    k.addRecipient(await identityToRecipient(await generateX25519Identity()));
    const two = inspectHeader(await k.encrypt("hi"))!;
    expect(two.x25519).toBe(2);
    expect(describeHeader(two)).toBe("2 keys");

    const q = new Encrypter();
    q.addRecipient(await identityToRecipient(await generateHybridIdentity()));
    const pqFile = await q.encrypt("hi");
    const pq = inspectHeader(pqFile)!;
    expect(pq.pq).toBe(1);
    expect(describeHeader(pq)).toBe("1 key · post-quantum");
    // Armored: the header is read from the decoded start of the text.
    expect(inspectHeader(armoredHead(armor.encode(pqFile)))!.pq).toBe(1);
  });

  it("returns null for incomplete headers", () => {
    expect(inspectHeader(enc("age-encryption.org/v1\n-> X25519 abc\n"))).toBeNull();
    expect(inspectHeader(enc("nope"))).toBeNull();
  });

  it("names SSH, hardware and plugin stanzas, and knows the browser can't open them", () => {
    const info = inspectHeader(
      enc("age-encryption.org/v1\n-> ssh-ed25519 a b\nxx\n-> piv-p256 a b\nxx\n-> mlkem768p256tag a b\nxx\n--- mac\n"),
    )!;
    expect(info.ssh).toBe(1);
    expect(info.tag).toBe(1);
    expect(info.pq).toBe(0);
    expect(info.other).toEqual(["piv-p256"]);
    expect(needsUnsupportedKey(info)).toBe(true);
    expect(needsUnsupportedKey({ ...info, x25519: 1 })).toBe(false);
  });

  it("tells when the method doesn't fit the file", () => {
    const pass = inspectHeader(enc("age-encryption.org/v1\n-> scrypt a 18\nxx\n--- mac\n"))!;
    expect(methodMismatch(pass, "keys")).toMatch(/passphrase/);
    expect(methodMismatch(pass, "passphrase")).toBeNull();
    const keys = inspectHeader(enc("age-encryption.org/v1\n-> X25519 a\nxx\n--- mac\n"))!;
    expect(methodMismatch(keys, "passphrase")).toMatch(/keys/);
    expect(methodMismatch(keys, "keys")).toBeNull();
  });
});

describe("parseRecipients", () => {
  it("accepts keys and comments, skips duplicates", async () => {
    const r = await identityToRecipient(await generateX25519Identity());
    const list = parseRecipients(`# Alice\n${r}\n\n  ${r}  \n`);
    expect(list.recipients).toEqual([r]);
    expect(list.issues).toEqual([]);
    expect(list.classic).toBe(1);
  });

  it("explains each kind of bad line, with its line number", async () => {
    const id = await generateX25519Identity();
    const r = await identityToRecipient(id);
    const list = parseRecipients(
      [id, "ssh-ed25519 AAAAC3Nz user@host", r.slice(0, -3), "age1yubikey1qwerty", "hello"].join("\n"),
    );
    expect(list.issues.map((i) => i.line)).toEqual([1, 2, 3, 4, 5]);
    expect(list.issues[0].problem).toMatch(/secret key/);
    expect(list.issues[1].problem).toMatch(/SSH/);
    expect(list.issues[2].problem).toMatch(/mistyped/);
    expect(list.issues[3].problem).toMatch(/plugin/);
    expect(list.recipients).toEqual([]);
  });

  it("refuses to mix post-quantum and classic keys, as age does", async () => {
    const classic = await identityToRecipient(await generateX25519Identity());
    const pq = await identityToRecipient(await generateHybridIdentity());
    expect(pq.startsWith("age1pq1")).toBe(true);
    expect(mixProblem(parseRecipients(`${classic}\n${pq}`))).toMatch(/can't be mixed/);
    expect(mixProblem(parseRecipients(pq))).toBeNull();
  });
});

describe("parseIdentities", () => {
  it("reads age-keygen files", async () => {
    const id = await generateHybridIdentity();
    const list = parseIdentities(keyFile(id, await identityToRecipient(id)));
    expect(list.identities).toEqual([id]);
    expect(list.issues).toEqual([]);
  });

  it("rejects public keys, SSH keys and encrypted key files", async () => {
    const r = await identityToRecipient(await generateX25519Identity());
    expect(parseIdentities(r).issues[0].problem).toMatch(/public key/);
    expect(parseIdentities("-----BEGIN OPENSSH PRIVATE KEY-----\nabc").issues[0].problem).toMatch(/SSH/);
    expect(parseIdentities("age-encryption.org/v1\n-> scrypt").issues[0].problem).toMatch(/encrypted/);
    expect(parseIdentities("AGE-SECRET-KEY-1NOPE").issues[0].problem).toMatch(/mistyped/);
  });
});

describe("publicLinesOnly", () => {
  it("never keeps secret keys or stray text", async () => {
    const id = await generateX25519Identity();
    const r = await identityToRecipient(id);
    expect(publicLinesOnly(`# Bob\n${r}\n${id}\nsome note\n# old: ${id}`)).toBe(`# Bob\n${r}`);
  });
});

describe("names", () => {
  it("adds and removes .age", () => {
    expect(outputName("a.pdf", "encrypt")).toBe("a.pdf.age");
    expect(outputName("a.pdf.age", "decrypt")).toBe("a.pdf");
    expect(outputName("a.PDF.AGE", "decrypt")).toBe("a.PDF");
    expect(outputName("message", "decrypt")).toBe("message.decrypted");
    expect(outputName(".age", "decrypt")).toBe(".age.decrypted");
  });

  it("numbers taken names like sage and page", () => {
    const first = (n: string) => [...take(nameCandidates(n), 3)];
    expect(first("report.pdf")).toEqual(["report.pdf", "report (1).pdf", "report (2).pdf"]);
    expect(first("archive.tar.gz")).toEqual(["archive.tar.gz", "archive (1).tar.gz", "archive (2).tar.gz"]);
    expect(first(".gitignore")).toEqual([".gitignore", ".gitignore (1)", ".gitignore (2)"]);
    expect(first("README")).toEqual(["README", "README (1)", "README (2)"]);
  });
});

function* take<T>(it: Iterable<T>, n: number) {
  for (const v of it) {
    if (n-- <= 0) return;
    yield v;
  }
}

describe("generatePassphrase", () => {
  it("is long, readable and random", () => {
    const a = generatePassphrase();
    expect(a).toMatch(/^[a-z2-9]{5}(-[a-z2-9]{5}){5}$/);
    expect(a).not.toMatch(/[ilo01]/);
    expect(generatePassphrase()).not.toBe(a);
  });
});

describe("formatSize", () => {
  it("counts in steps of 1000, one digit from MB on", () => {
    expect([0, 999, 1000, 4600, 999_499, 999_500, 393_000_000, 999_960_000, 14_100_000_000].map(formatSize)).toEqual([
      "0 B", "999 B", "1 kB", "5 kB", "999 kB", "1.0 MB", "393.0 MB", "1.0 GB", "14.1 GB",
    ]);
  });
});

describe("header edge cases", () => {
  const header = (...types: string[]) =>
    inspectHeader(enc(`age-encryption.org/v1\n${types.map((t) => `-> ${t} a\nxx\n`).join("")}--- mac\n`))!;

  it("knows both generations of hardware-key stanzas", () => {
    for (const t of ["p256tag", "p256tagv2", "mlkem768p256tag", "mlkem768p256tagv2"]) {
      expect(header(t).tag).toBe(1);
      expect(header(t).other).toEqual([]);
      expect(needsUnsupportedKey(header(t))).toBe(true);
    }
  });

  it("ignores rage's grease stanzas", () => {
    expect(describeHeader(header("X25519", "Kx-grease"))).toBe("1 key");
  });

  it("reads armored headers with many post-quantum recipients", async () => {
    const e = new Encrypter();
    for (let i = 0; i < 20; i++) e.addRecipient(await identityToRecipient(await generateHybridIdentity()));
    expect(inspectHeader(armoredHead(armor.encode(await e.encrypt("hi"))))!.pq).toBe(20);
  });
});

describe("friendlyError", () => {
  it("doesn't blame the age file for other failures", () => {
    const gone = "The requested file could not be read, typically due to permission problems that have occurred after a reference to a file was acquired.";
    expect(friendlyError(gone, "keys", "encrypt")).toMatch(/couldn't be read/);
    expect(friendlyError(gone, "keys")).toMatch(/couldn't be read/);
    expect(friendlyError("Name is not allowed.", "keys")).toMatch(/this name/);
    expect(friendlyError("The stream was closed", "keys", "encrypt")).toBe("The stream was closed");
    expect(friendlyError("no recipient stanzas", "keys")).toMatch(/valid age file/);
  });

  it("maps typage errors", () => {
    expect(friendlyError(new Error("no identity matched any of the file's recipients"), "passphrase")).toBe("Wrong passphrase.");
    expect(friendlyError(new Error("no identity matched any of the file's recipients"), "keys")).toMatch(/secret keys/);
    expect(friendlyError("invalid header HMAC", "keys")).toMatch(/damaged/);
    expect(friendlyError(new Error("armor: invalid header"), "keys")).toMatch(/armored text/);
    expect(friendlyError(new Error("invalid stanza"), "keys")).toMatch(/valid age file/);
  });
});
