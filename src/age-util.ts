// Pure helpers shared by the page and the worker: file sniffing, header inspection,
// key list parsing, output names and error messages. No DOM, no typage state.
import { Decrypter, Encrypter } from "age-encryption";

export const AGE_MAGIC = "age-encryption.org/v1\n";
export const ARMOR_BEGIN = "-----BEGIN AGE ENCRYPTED FILE-----";
export const ARMOR_END = "-----END AGE ENCRYPTED FILE-----";

/** Armor needs the whole file in memory (typage has no streaming armor). */
export const ARMOR_LIMIT = 64_000_000;

export type Kind = "plain" | "age" | "armored";

/** Tell an age file from anything else by its first bytes, not its name. */
export function sniff(head: Uint8Array): Kind {
  if (latin1(head.subarray(0, 64)).startsWith(AGE_MAGIC)) return "age";
  // Armor may come with a UTF-8 BOM, or as UTF-16 (PowerShell 5.1's ">" redirect writes that).
  if (decodeText(head.subarray(0, 256)).replace(/^\s+/, "").startsWith(ARMOR_BEGIN)) return "armored";
  return "plain";
}

/** Decode text by its byte-order mark: UTF-16 LE/BE, else UTF-8 (a UTF-8 BOM is dropped). */
export function decodeText(b: Uint8Array): string {
  if (b[0] === 0xff && b[1] === 0xfe) return new TextDecoder("utf-16le").decode(b);
  if (b[0] === 0xfe && b[1] === 0xff) return new TextDecoder("utf-16be").decode(b);
  return new TextDecoder().decode(b);
}

export function latin1(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode(...b.subarray(i, i + 8192));
  return s;
}

export interface HeaderInfo {
  passphrase: boolean;
  /** Classic X25519 (age1...) recipients. */
  x25519: number;
  /** Post-quantum hybrid recipients (age1pq1...). */
  pq: number;
  /** Hardware-key recipients (age1tag1..., age1tagpq1..., e.g. YubiKey); typage can encrypt to them but not decrypt. */
  tag: number;
  ssh: number;
  /** Stanza types this page can't use (plugins). */
  other: string[];
}

/** Read the recipient types from a binary header. Null if the header isn't complete or valid. */
export function inspectHeader(head: Uint8Array): HeaderInfo | null {
  const text = latin1(head);
  if (!text.startsWith(AGE_MAGIC)) return null;
  const end = text.indexOf("\n--- ");
  if (end < 0) return null;
  const info: HeaderInfo = { passphrase: false, x25519: 0, pq: 0, tag: 0, ssh: 0, other: [] };
  for (const line of text.slice(AGE_MAGIC.length, end).split("\n")) {
    if (!line.startsWith("-> ")) continue;
    const type = line.slice(3).split(" ")[0];
    if (type === "scrypt") info.passphrase = true;
    else if (type === "X25519") info.x25519++;
    else if (type === "mlkem768x25519") info.pq++;
    else if (/^(mlkem768)?p256tag(v2)?$/.test(type)) info.tag++; // v2 since age v1.4
    else if (type.startsWith("ssh-")) info.ssh++;
    else if (type.endsWith("-grease")) continue; // random filler stanzas that rage adds; not a recipient
    else if (!info.other.includes(type)) info.other.push(type);
  }
  return info;
}

/** Decode the start of an armored file, enough to read its header (post-quantum recipients take ~1.6 KB each). */
export function armoredHead(text: string, maxLines = 5000): Uint8Array {
  const lines = text.replace(/^\s+/, "").split(/\r?\n/);
  if (lines[0] !== ARMOR_BEGIN) return new Uint8Array();
  let b64 = "";
  for (const line of lines.slice(1, maxLines + 1)) {
    if (line.startsWith("-----")) break;
    b64 += line;
  }
  b64 = b64.slice(0, b64.length - (b64.length % 4));
  try {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return new Uint8Array();
  }
}

export function describeHeader(info: HeaderInfo): string {
  if (info.passphrase) return "passphrase";
  const parts: string[] = [];
  const keys = info.x25519 + info.pq + info.tag + info.ssh;
  if (keys) parts.push(`${keys} key${keys === 1 ? "" : "s"}`);
  if (info.pq && !info.x25519 && !info.tag && !info.ssh) parts.push("post-quantum");
  if (info.tag) parts.push("hardware key");
  if (info.ssh) parts.push("SSH");
  if (info.other.length) parts.push(`plugin: ${info.other.join(", ")}`);
  return parts.join(" · ") || "unknown";
}

export interface LineIssue {
  line: number;
  problem: string;
}

export interface RecipientList {
  recipients: string[];
  issues: LineIssue[];
  pq: number;
  classic: number;
}

/** Parse "Encrypt to": one public key per line, # comments. Mirrors age's own checks. */
export function parseRecipients(text: string): RecipientList {
  const out: RecipientList = { recipients: [], issues: [], pq: 0, classic: 0 };
  const seen = new Set<string>();
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;
    const problem = recipientProblem(line);
    if (problem) {
      out.issues.push({ line: i + 1, problem });
      return;
    }
    if (seen.has(line)) return;
    seen.add(line);
    out.recipients.push(line);
    if (line.startsWith("age1pq1") || line.startsWith("age1tagpq1")) out.pq++;
    else out.classic++;
  });
  return out;
}

function recipientProblem(line: string): string | null {
  if (line.startsWith("AGE-SECRET-KEY-"))
    return "this is a secret key. Paste its public key (age1...) here and keep the secret key private";
  if (line.startsWith("AGE-PLUGIN-")) return "this is a plugin identity, not a public key";
  if (/^(ssh-|ecdsa-|sk-)/.test(line)) return "SSH keys aren't supported in the browser; use an age key (age1...)";
  if (/\s/.test(line)) return "a key can't contain spaces";
  if (!line.startsWith("age1")) return "not an age public key (age1...)";
  try {
    new Encrypter().addRecipient(line);
  } catch {
    const plugin = /^age1([a-z0-9]+)1/.exec(line);
    if (plugin && !["pq", "tag", "tagpq"].includes(plugin[1]))
      return `plugin keys (age1${plugin[1]}1...) aren't supported in the browser`;
    return "not a valid age public key (mistyped or cut off?)";
  }
  return null;
}

/** age refuses to mix post-quantum and classic recipients: the classic one would make the file breakable. */
export function mixProblem(list: RecipientList): string | null {
  if (list.pq && list.classic)
    return "Post-quantum (age1pq1...) and classic keys can't be mixed in one file: the classic key would make it breakable by a quantum computer. Use only one kind.";
  return null;
}

export interface IdentityList {
  identities: string[];
  issues: LineIssue[];
}

/** Parse secret keys: pasted, or the contents of age-keygen files (with their # comments). */
export function parseIdentities(text: string): IdentityList {
  const out: IdentityList = { identities: [], issues: [] };
  if (text.startsWith(AGE_MAGIC) || text.trimStart().startsWith(ARMOR_BEGIN)) {
    out.issues.push({ line: 1, problem: "this key file is itself age-encrypted; encrypted key files aren't supported yet" });
    return out;
  }
  if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text)) {
    out.issues.push({ line: 1, problem: "SSH private keys aren't supported in the browser; use an age key (AGE-SECRET-KEY-1...)" });
    return out;
  }
  const seen = new Set<string>();
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;
    let problem: string | null = null;
    if (line.startsWith("age1")) problem = "this is a public key; decrypting needs the secret key (AGE-SECRET-KEY-1...)";
    else if (line.startsWith("AGE-PLUGIN-")) problem = "plugin identities (e.g. YubiKey) aren't supported in the browser";
    else if (!line.startsWith("AGE-SECRET-KEY-")) problem = "not an age secret key (AGE-SECRET-KEY-1...)";
    else {
      try {
        new Decrypter().addIdentity(line);
      } catch {
        problem = "not a valid age secret key (mistyped or cut off?)";
      }
    }
    if (problem) out.issues.push({ line: i + 1, problem });
    else if (!seen.has(line)) {
      seen.add(line);
      out.identities.push(line);
    }
  });
  return out;
}

/** Keep only what is safe to remember: comments and lines that look like public keys. */
export function publicLinesOnly(text: string): string {
  return text
    .split(/\r?\n/)
    .filter((l) => {
      const t = l.trim();
      if (/AGE-SECRET-KEY-|AGE-PLUGIN-/i.test(t)) return false;
      return t === "" || t.startsWith("#") || /^age1[a-z0-9]+$/.test(t);
    })
    .join("\n")
    .trim();
}

export function outputName(name: string, op: "encrypt" | "decrypt"): string {
  if (op === "encrypt") return `${name}.age`;
  if (name.toLowerCase().endsWith(".age") && name.length > 4) return name.slice(0, -4);
  return `${name}.decrypted`;
}

/** "name.ext", "name (1).ext", ... Keeps double extensions like .tar.gz together and dotfiles intact. */
export function* nameCandidates(name: string): Generator<string> {
  yield name;
  let base = name;
  let ext = "";
  const m = /^(.+?)((?:\.tar)?\.[^.\s]{1,10})$/i.exec(name);
  if (m && !(name.startsWith(".") && name.indexOf(".", 1) < 0)) {
    base = m[1];
    ext = m[2];
  }
  for (let i = 1; i < 10000; i++) yield `${base} (${i})${ext}`;
}

/** "5 kB", "393.0 MB": steps of 1000, one digit after the point from MB on. */
export function formatSize(n: number): string {
  if (n < 1000) return `${n} B`;
  if (n < 999_500) return `${Math.round(n / 1000)} kB`;
  const units = ["MB", "GB", "TB"];
  let v = n / 1e6;
  let u = 0;
  while (v >= 999.95 && u < units.length - 1) {
    v /= 1000;
    u++;
  }
  return `${v.toFixed(1)} ${units[u]}`;
}

/** Turn typage's and the browser's errors into something a person can act on. */
export function friendlyError(err: unknown, method: "passphrase" | "keys", op: "encrypt" | "decrypt" = "decrypt"): string {
  const msg = err instanceof Error ? err.message : String(err);
  if (/file could not be read|I\/O read operation failed/i.test(msg))
    return "The file couldn't be read. It may have been changed, moved or deleted since you added it; add it again.";
  if (/name is not allowed/i.test(msg))
    return "The browser doesn't allow saving a file with this name to a folder. Turn off \"Save to a folder\" and download it instead.";
  if (op === "encrypt") return msg; // the rest is about reading age files
  if (/no identity matched/i.test(msg))
    return method === "passphrase" ? "Wrong passphrase." : "None of your secret keys can open this file.";
  if (/invalid header HMAC/i.test(msg)) return "Wrong key, or the file header was damaged or changed.";
  if (/work factor is too high/i.test(msg)) return "This file's passphrase setting is too costly to decrypt here.";
  if (/not the only one/i.test(msg)) return "This file mixes a passphrase with keys, which age doesn't allow.";
  if (/^armor:/.test(msg))
    return "The armored text is damaged or incomplete. Paste only the part from -----BEGIN to -----END.";
  if (/invalid (header|stanza|version)|non-ASCII byte in header|invalid \w+ stanza|recipient stanzas|header is larger/i.test(msg))
    return "This isn't a valid age file (its header is damaged).";
  if (/decrypt|chunk|stream|truncat|ciphertext|tag|unexpected end|empty/i.test(msg))
    return "The file is damaged or incomplete; nothing was saved.";
  return msg;
}

/** A random passphrase: 6 groups of 5 from a 31-character alphabet, about 148 bits. */
export function generatePassphrase(): string {
  const alphabet = "abcdefghjkmnpqrstuvwxyz23456789"; // no look-alikes (i, l, o, 0, 1)
  const limit = 256 - (256 % alphabet.length); // rejection sampling: no modulo bias
  const chars: string[] = [];
  const buf = new Uint8Array(64);
  while (chars.length < 30) {
    crypto.getRandomValues(buf);
    for (const b of buf) if (b < limit && chars.length < 30) chars.push(alphabet[b % alphabet.length]);
  }
  const groups: string[] = [];
  for (let g = 0; g < 6; g++) groups.push(chars.slice(g * 5, g * 5 + 5).join(""));
  return groups.join("-");
}

/** The same layout as age-keygen's output. */
export function keyFile(identity: string, recipient: string, now = new Date()): string {
  const created = now.toISOString().replace(/\.\d{3}Z$/, "Z");
  return `# created: ${created}\n# public key: ${recipient}\n${identity}\n`;
}

/** True when this browser version has no way to open the file: only SSH, hardware or plugin recipients. */
export function needsUnsupportedKey(info: HeaderInfo | null): boolean {
  if (!info || info.passphrase || info.x25519 || info.pq) return false;
  return info.tag + info.ssh + info.other.length > 0;
}

/** Whether the file can be opened with the chosen method; a message if not. */
export function methodMismatch(info: HeaderInfo | null, method: "passphrase" | "keys"): string | null {
  if (!info) return null;
  if (method === "passphrase" && !info.passphrase) return "Encrypted to keys, not a passphrase. Use Secret keys.";
  if (method === "keys" && info.passphrase) return "Encrypted with a passphrase, not keys. Use Passphrase.";
  return null;
}
