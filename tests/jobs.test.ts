// Round trips through the same functions the worker uses, plus interop with the official age CLI.
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { generateHybridIdentity, generateX25519Identity, identityToRecipient } from "age-encryption";
import { friendlyError, keyFile } from "../src/age-util";
import { decryptArmored, decryptStream, encryptArmored, encryptStream, tap, type Keys } from "../src/jobs";

const toStream = (b: Uint8Array) => new Blob([b as Uint8Array<ArrayBuffer>]).stream();
const readAll = async (s: ReadableStream<Uint8Array>) => new Uint8Array(await new Response(s).arrayBuffer());
const sample = (n: number) => {
  const b = new Uint8Array(n);
  for (let i = 0; i < n; i++) b[i] = (i * 31 + 7) & 255;
  return b;
};
const pass = (p: string, logN = 10): Keys => ({ method: "passphrase", passphrase: p, logN });

describe("round trips", () => {
  it("passphrase, streaming, across chunk boundaries", async () => {
    for (const n of [0, 1, 65536, 65537, 300_000]) {
      const data = sample(n);
      const ct = await readAll(await encryptStream(toStream(data), pass("correct horse")));
      const pt = await readAll(await decryptStream(toStream(ct), pass("correct horse")));
      expect(pt).toEqual(data);
    }
  });

  it("classic and post-quantum keys", async () => {
    for (const gen of [generateX25519Identity, generateHybridIdentity]) {
      const id = await gen();
      const data = sample(100_000);
      const ct = await readAll(await encryptStream(toStream(data), { method: "keys", recipients: [await identityToRecipient(id)] }));
      expect(await readAll(await decryptStream(toStream(ct), { method: "keys", identities: [id] }))).toEqual(data);
    }
  });

  it("armored text", async () => {
    const text = await encryptArmored("héllo wörld", pass("pw"));
    expect(text.startsWith("-----BEGIN AGE ENCRYPTED FILE-----")).toBe(true);
    expect(new TextDecoder().decode(await decryptArmored(text, pass("pw")))).toBe("héllo wörld");
  });

  it("wrong passphrase fails before any output", async () => {
    const ct = await readAll(await encryptStream(toStream(sample(10)), pass("right")));
    const err = await decryptStream(toStream(ct), pass("wrong")).catch((e) => e);
    expect(friendlyError(err, "passphrase")).toBe("Wrong passphrase.");
  });

  it("the wrong key fails with a clear message", async () => {
    const ct = await readAll(await encryptStream(toStream(sample(10)), { method: "keys", recipients: [await identityToRecipient(await generateX25519Identity())] }));
    const err = await decryptStream(toStream(ct), { method: "keys", identities: [await generateX25519Identity()] }).catch((e) => e);
    expect(friendlyError(err, "keys")).toMatch(/None of your secret keys/);
  });

  it("truncated and tampered files fail instead of producing output", async () => {
    const ct = await readAll(await encryptStream(toStream(sample(200_000)), pass("pw")));
    const truncated = ct.slice(0, ct.length - 1000);
    await expect(readAll(await decryptStream(toStream(truncated), pass("pw")))).rejects.toThrow();
    const tampered = ct.slice();
    tampered[tampered.length - 5] ^= 1;
    await expect(readAll(await decryptStream(toStream(tampered), pass("pw")))).rejects.toThrow();
  });
});

// ---------- interop with the official age CLI ----------

function findAge(): string | null {
  const env = process.env.WSAGE_TEST_AGE;
  if (env) return env;
  for (const dir of (process.env.PATH ?? "").split(delimiter)) {
    for (const name of ["age.exe", "age"]) if (dir && existsSync(join(dir, name))) return join(dir, name);
  }
  return null;
}
const AGE = findAge();
if (!AGE && process.env.WSAGE_REQUIRE_INTEROP) throw new Error("age CLI not found (WSAGE_REQUIRE_INTEROP is set)");

describe.skipIf(!AGE)("interop with age CLI", () => {
  const dir = mkdtempSync(join(tmpdir(), "wsage-"));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));
  // age finds age-plugin-batchpass on PATH; keep it next to age.exe.
  const env = { ...process.env, PATH: `${dirname(AGE ?? ".")}${delimiter}${process.env.PATH}` };
  const age = (args: string[], input?: Uint8Array, extra: Record<string, string> = {}) =>
    new Uint8Array(execFileSync(AGE!, args, { input, env: { ...env, ...extra }, maxBuffer: 64 << 20 }));
  const data = sample(150_000);

  for (const [label, gen] of [["classic", generateX25519Identity], ["post-quantum", generateHybridIdentity]] as const) {
    it(`wsage -> age, ${label} key`, async () => {
      const id = await gen();
      const keyPath = join(dir, `${label}-key.txt`);
      writeFileSync(keyPath, keyFile(id, await identityToRecipient(id)));
      const ct = await readAll(await encryptStream(toStream(data), { method: "keys", recipients: [await identityToRecipient(id)] }));
      expect(age(["-d", "-i", keyPath], ct)).toEqual(data);
    });

    it(`age -> wsage, ${label} key (binary and armored)`, async () => {
      const id = await gen();
      const keyPath = join(dir, `${label}-key2.txt`);
      writeFileSync(keyPath, keyFile(id, await identityToRecipient(id)));
      const recipient = await identityToRecipient(id);
      const ct = age(["-e", "-r", recipient], data);
      expect(await readAll(await decryptStream(toStream(ct), { method: "keys", identities: [id] }))).toEqual(data);
      const armored = new TextDecoder().decode(age(["-e", "-a", "-r", recipient], data));
      expect(await decryptArmored(armored, { method: "keys", identities: [id] })).toEqual(data);
    });
  }

  it("age-keygen files load as identities", async () => {
    const keygen = join(dirname(AGE!), process.platform === "win32" ? "age-keygen.exe" : "age-keygen");
    if (!existsSync(keygen)) return;
    const keyPath = join(dir, "keygen.txt");
    execFileSync(keygen, ["-o", keyPath], { env });
    const { parseIdentities } = await import("../src/age-util");
    const ids = parseIdentities(readFileSync(keyPath, "utf8"));
    expect(ids.issues).toEqual([]);
    const ct = age(["-e", "-i", keyPath], data);
    expect(await readAll(await decryptStream(toStream(ct), { method: "keys", identities: ids.identities }))).toEqual(data);
  });

  it("passphrase both ways, at age's default work factor", async () => {
    const pw = "interop passphrase";
    const ct = await readAll(await encryptStream(toStream(data), { method: "passphrase", passphrase: pw }));
    expect(age(["-d", "-j", "batchpass"], ct, { AGE_PASSPHRASE: pw })).toEqual(data);
    const ct2 = age(["-e", "-j", "batchpass"], data, { AGE_PASSPHRASE: pw });
    expect(await readAll(await decryptStream(toStream(ct2), { method: "passphrase", passphrase: pw }))).toEqual(data);
  });
});

describe("armor errors", () => {
  it("are tagged so the page can tell damaged armor from a damaged header", async () => {
    const text = await encryptArmored("hi", pass("pw"));
    const err = await decryptArmored(text.replace("-----END", "-----XEND"), pass("pw")).catch((e) => e);
    expect(String(err.message)).toMatch(/^armor:/);
    expect(friendlyError(err, "passphrase")).toMatch(/armored text/);
  });

  it("a truncated binary file reports damage, not a raw library message", async () => {
    const ct = await readAll(await encryptStream(toStream(sample(10)), pass("pw")));
    const err = await readAll(await decryptStream(toStream(ct.slice(0, ct.length - 20)), pass("pw"))).catch((e) => e);
    expect(friendlyError(err, "passphrase")).toMatch(/damaged or incomplete/);
  });
});

describe("tap", () => {
  it("keeps a decrypt error from the source", async () => {
    const ct = await readAll(await encryptStream(toStream(sample(100_000)), pass("pw")));
    ct[ct.length - 3] ^= 1;
    const t = tap(await decryptStream(toStream(ct), pass("pw")));
    await new Response(t.stream).blob().catch(() => {});
    expect(friendlyError(t.error(), "passphrase")).toMatch(/damaged/);
  });

  it("doesn't mask an error on the writing side", async () => {
    const t = tap(toStream(sample(300_000)));
    const sink = new WritableStream({ write() { throw new Error("disk full"); } });
    const err = await t.stream.pipeTo(sink).catch((e) => e);
    expect(t.error()).toBeUndefined();
    expect(String(err.message ?? err)).toMatch(/disk full/);
  });

  it("doesn't mask an abort", async () => {
    const t = tap(toStream(sample(300_000)));
    const ctl = new AbortController();
    const sink = new WritableStream({ write() { ctl.abort(); } });
    await t.stream.pipeTo(sink, { signal: ctl.signal }).catch(() => {});
    expect(t.error()).toBeUndefined();
  });
});
