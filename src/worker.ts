// Runs all crypto off the page's thread: scrypt (age's passphrase key derivation) takes
// about a second and 256 MB, and would freeze the page if it ran there.
import { decodeText, nameCandidates } from "./age-util";
import { counter, decryptArmored, decryptStream, encryptArmored, encryptStream, tap, type Keys } from "./jobs";

export interface FileJob {
  type: "file";
  id: number;
  op: "encrypt" | "decrypt";
  keys: Keys;
  /** Encrypt: write ASCII armor. Decrypt: the input is armored. */
  armor: boolean;
  file: File;
  outName: string;
  /** Chromium: stream straight into this folder instead of building a Blob in memory. */
  dir?: FileSystemDirectoryHandle;
}

export interface TextJob {
  type: "text";
  id: number;
  op: "encrypt" | "decrypt";
  keys: Keys;
  text: string;
}

export type WorkerIn = FileJob | TextJob | { type: "cancel"; id: number };

export type WorkerOut =
  | { type: "progress"; id: number; done: number }
  /** Sent before writing into a folder, so the page can remove the file if it has to kill the worker. */
  | { type: "writing"; id: number; name: string }
  | { type: "file-done"; id: number; blob?: Blob; savedAs?: string }
  /** Decrypted "text" that isn't valid UTF-8 comes back as a file instead of mangled text. */
  | { type: "text-done"; id: number; text?: string; blob?: Blob }
  | { type: "error"; id: number; message: string; cancelled: boolean };

const scope = self as unknown as {
  postMessage(m: WorkerOut): void;
  onmessage: ((ev: MessageEvent<WorkerIn>) => void) | null;
};
const running = new Map<number, AbortController>();
const post = (m: WorkerOut) => scope.postMessage(m);

scope.onmessage = (ev: MessageEvent<WorkerIn>) => {
  const msg = ev.data;
  if (msg.type === "cancel") {
    running.get(msg.id)?.abort();
    return;
  }
  const ctl = new AbortController();
  running.set(msg.id, ctl);
  const work = msg.type === "text" ? runText(msg) : runFile(msg, ctl.signal);
  work
    .catch((err: unknown) => {
      const cancelled = ctl.signal.aborted;
      post({ type: "error", id: msg.id, cancelled, message: err instanceof Error ? err.message : String(err) });
    })
    .finally(() => running.delete(msg.id));
};

async function runText(job: TextJob) {
  if (job.op === "encrypt") {
    post({ type: "text-done", id: job.id, text: await encryptArmored(job.text, job.keys) });
    return;
  }
  const plain = await decryptArmored(job.text, job.keys);
  try {
    post({ type: "text-done", id: job.id, text: new TextDecoder("utf-8", { fatal: true }).decode(plain) });
  } catch {
    post({ type: "text-done", id: job.id, blob: new Blob([plain as Uint8Array<ArrayBuffer>]) });
  }
}

async function runFile(job: FileJob, signal: AbortSignal) {
  let last = 0;
  const progress = (n: number) => {
    const now = Date.now();
    if (now - last > 100) {
      last = now;
      post({ type: "progress", id: job.id, done: n });
    }
  };

  let output: ReadableStream<Uint8Array>;
  if (job.armor) {
    // Armor isn't streamable in typage: the whole file goes through memory (the page limits the size).
    const data =
      job.op === "encrypt"
        ? new TextEncoder().encode(await encryptArmored(new Uint8Array(await job.file.arrayBuffer()), job.keys))
        : await decryptArmored(decodeText(new Uint8Array(await job.file.arrayBuffer())), job.keys);
    progress(job.file.size);
    output = new Blob([data as Uint8Array<ArrayBuffer>]).stream();
  } else {
    const input = job.file.stream().pipeThrough(counter(progress));
    output = job.op === "encrypt" ? await encryptStream(input, job.keys) : await decryptStream(input, job.keys);
  }

  // Keep the real error: some browsers turn a failed body stream into a generic TypeError.
  const tapped = tap(output);
  try {
    if (job.dir) {
      const savedAs = await saveToFolder(job, tapped.stream, signal);
      post({ type: "file-done", id: job.id, savedAs });
    } else {
      // Collect into a Blob; the page offers it as a download. Nothing is kept if the stream fails.
      const blob = await new Response(tapped.stream.pipeThrough(new TransformStream(), { signal })).blob();
      post({ type: "file-done", id: job.id, blob });
    }
  } catch (err) {
    throw tapped.error() ?? err;
  }
}

/**
 * Write to a new file in the folder, never replacing one: "name (1).ext" if the name is taken.
 * The File System Access API has no exclusive create, so this is check-then-create: another program
 * creating the same name in that instant could be overwritten. Jobs here run one at a time.
 */
async function saveToFolder(job: FileJob, data: ReadableStream<Uint8Array>, signal: AbortSignal): Promise<string> {
  const dir = job.dir!;
  for (const candidate of nameCandidates(job.outName)) {
    if (await exists(dir, candidate)) continue;
    const handle = await dir.getFileHandle(candidate, { create: true });
    post({ type: "writing", id: job.id, name: candidate });
    try {
      // The browser writes to a temporary file and only replaces the (new, empty) file on close,
      // so a failed or cancelled run leaves no half-written output.
      const writable = await handle.createWritable();
      await data.pipeTo(writable, { signal });
      return candidate;
    } catch (err) {
      await dir.removeEntry(candidate).catch(() => {});
      throw err;
    }
  }
  throw new Error("no free file name");
}

async function exists(dir: FileSystemDirectoryHandle, name: string): Promise<boolean> {
  try {
    await dir.getFileHandle(name);
    return true;
  } catch (err) {
    if (err instanceof DOMException && err.name === "NotFoundError") return false;
    if (err instanceof DOMException && err.name === "TypeMismatchError") return true; // a folder has that name
    throw err;
  }
}
