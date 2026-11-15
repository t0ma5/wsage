// The crypto operations, on top of typage. Used by the worker and by the tests.
import { Decrypter, Encrypter, armor } from "age-encryption";

export interface Keys {
  method: "passphrase" | "keys";
  passphrase?: string;
  /** Public keys, for encrypting. */
  recipients?: string[];
  /** Secret keys, for decrypting. */
  identities?: string[];
  /** scrypt work factor for passphrase encryption. age's default (18) unless a test lowers it. */
  logN?: number;
}

export function makeEncrypter(k: Keys): Encrypter {
  const e = new Encrypter();
  if (k.method === "passphrase") {
    if (!k.passphrase) throw new Error("no passphrase");
    if (k.logN) e.setScryptWorkFactor(k.logN);
    e.setPassphrase(k.passphrase);
  } else {
    if (!k.recipients?.length) throw new Error("no recipients");
    for (const r of k.recipients) e.addRecipient(r);
  }
  return e;
}

export function makeDecrypter(k: Keys): Decrypter {
  const d = new Decrypter();
  if (k.method === "passphrase") {
    if (!k.passphrase) throw new Error("no passphrase");
    d.addPassphrase(k.passphrase);
  } else {
    if (!k.identities?.length) throw new Error("no identities");
    for (const i of k.identities) d.addIdentity(i);
  }
  return d;
}

export async function encryptStream(input: ReadableStream<Uint8Array>, k: Keys): Promise<ReadableStream<Uint8Array>> {
  return makeEncrypter(k).encrypt(input);
}

/** Resolves once the header is decrypted (wrong key or passphrase fails here); the payload is checked while streaming. */
export async function decryptStream(input: ReadableStream<Uint8Array>, k: Keys): Promise<ReadableStream<Uint8Array>> {
  return makeDecrypter(k).decrypt(input);
}

export async function encryptArmored(data: Uint8Array | string, k: Keys): Promise<string> {
  return armor.encode(await makeEncrypter(k).encrypt(data));
}

export async function decryptArmored(text: string, k: Keys): Promise<Uint8Array> {
  let data: Uint8Array;
  try {
    data = armor.decode(text);
  } catch (err) {
    // Tag armor errors so the page can tell "damaged armor" from "damaged age header".
    throw new Error(`armor: ${err instanceof Error ? err.message : String(err)}`);
  }
  return makeDecrypter(k).decrypt(data);
}

/** Passes bytes through unchanged and reports the running total. */
export function counter(onBytes: (total: number) => void): TransformStream<Uint8Array, Uint8Array> {
  let total = 0;
  return new TransformStream({
    transform(chunk, controller) {
      total += chunk.length;
      onBytes(total);
      controller.enqueue(chunk);
    },
  });
}

/**
 * Wrap a stream and remember the first error the *source* raised (a decrypt failure), so it isn't
 * lost behind a generic error. Errors on the writing side (disk full, abort) cancel this stream and
 * are reported as they are.
 */
export function tap(source: ReadableStream<Uint8Array>) {
  let failure: unknown;
  let cancelled = false;
  const reader = source.getReader();
  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      let result: ReadableStreamReadResult<Uint8Array>;
      try {
        result = await reader.read();
      } catch (err) {
        if (!cancelled) {
          failure = err;
          controller.error(err);
        }
        return;
      }
      if (cancelled) return;
      if (result.done) controller.close();
      else controller.enqueue(result.value);
    },
    cancel(reason) {
      cancelled = true;
      return reader.cancel(reason);
    },
  });
  return { stream, error: () => failure };
}
