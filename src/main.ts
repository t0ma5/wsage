import "./style.css";
import { generateHybridIdentity, generateX25519Identity, identityToRecipient } from "age-encryption";
import {
  ARMOR_BEGIN,
  ARMOR_LIMIT,
  armoredHead,
  decodeText,
  describeHeader,
  formatSize,
  friendlyError,
  generatePassphrase,
  inspectHeader,
  keyFile,
  methodMismatch,
  mixProblem,
  needsUnsupportedKey,
  outputName,
  parseIdentities,
  parseRecipients,
  publicLinesOnly,
  sniff,
  type HeaderInfo,
  type IdentityList,
  type Kind,
  type RecipientList,
} from "./age-util";
import type { Keys } from "./jobs";
import { menuButton, showMessage } from "./look";
import type { FileJob, TextJob, WorkerIn, WorkerOut } from "./worker";

/** Armored input is ~1.35x the data; UTF-16 armor doubles that. */
const armoredInputLimit = (e: Entry) => ARMOR_LIMIT * (e.utf16 ? 2.8 : 1.4);
const UNSUPPORTED = "Needs an SSH key, a hardware key (e.g. YubiKey) or a plugin, which the browser version can't use.";

// ---------- state ----------

type Status = "ready" | "working" | "done" | "error";
interface Entry {
  id: number;
  file: File;
  kind: Kind;
  info: HeaderInfo | null;
  status: Status;
  done: number;
  message: string;
  url?: string;
  /** The result was downloaded at least once: leaving the page loses nothing. */
  saved?: boolean;
  outName?: string;
  /** Armored text saved as UTF-16 (BOM FF FE / FE FF). */
  utf16?: boolean;
}
type Method = "passphrase" | "keys";

let entries: Entry[] = [];
let nextId = 1;
let tab: "files" | "text" = "files";
let method: Method = "passphrase";
let methodChosen = false; // the user picked a method by hand; stop auto-switching it
let busy = false;
let cancelRequested = false;
let generatedPass = false;
let textResultReady = false; // the Text tab has a result to show
let textResult: { text?: string; blob?: Blob; name: string } = { name: "message.txt" };

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const els = {
  tabs: $("tabs"),
  tabFiles: $("tab-files"),
  tabText: $("tab-text"),
  panelFiles: $("panel-files"),
  panelText: $("panel-text"),
  drop: $<HTMLLabelElement>("drop"),
  fileInput: $<HTMLInputElement>("file-input"),
  list: $<HTMLUListElement>("file-list"),
  fileActions: $("file-actions"),
  clear: $<HTMLButtonElement>("clear"),
  downloadAll: $<HTMLButtonElement>("download-all"),
  textInput: $<HTMLTextAreaElement>("text-input"),
  setup: $("setup"),
  modeTitle: $("mode-title"),
  mPass: $<HTMLButtonElement>("m-pass"),
  mKeys: $<HTMLButtonElement>("m-keys"),
  passBox: $("pass-box"),
  pass1: $<HTMLInputElement>("pass1"),
  pass2: $<HTMLInputElement>("pass2"),
  pass2Box: $("pass2-box"),
  pass2Note: $("pass2-note"),
  passShow: $<HTMLButtonElement>("pass-show"),
  passGen: $<HTMLButtonElement>("pass-gen"),
  passCopy: $<HTMLButtonElement>("pass-copy"),
  passTools: $("pass-tools"),
  keysEnc: $("keys-enc"),
  keysDec: $("keys-dec"),
  recipients: $<HTMLTextAreaElement>("recipients"),
  recipientsNote: $("recipients-note"),
  recipientsLoad: $<HTMLButtonElement>("recipients-load"),
  identities: $<HTMLTextAreaElement>("identities"),
  identitiesNote: $("identities-note"),
  identitiesLoad: $<HTMLButtonElement>("identities-load"),
  identitiesShow: $<HTMLButtonElement>("identities-show"),
  options: $("options"),
  armorOpt: $("armor-opt"),
  armor: $<HTMLInputElement>("armor"),
  folderOpt: $("folder-opt"),
  toFolder: $<HTMLInputElement>("to-folder"),
  hint: $("hint"),
  go: $<HTMLButtonElement>("go"),
  cancel: $<HTMLButtonElement>("cancel"),
  textOut: $("text-out"),
  textOutLabel: $("text-out-label"),
  textResult: $<HTMLTextAreaElement>("text-result"),
  textResultField: $("text-result-field"),
  textCopy: $<HTMLButtonElement>("text-copy"),
  textDownload: $<HTMLButtonElement>("text-download"),
  keygenOpen: $<HTMLButtonElement>("keygen-open"),
  aux: $<HTMLInputElement>("aux-input"),
};

const canStreamToFolder = "showDirectoryPicker" in window;

// Parsing validates every key with typage; do it once per change, not on every render.
let recipientsCache: { text: string; list: RecipientList } | null = null;
let identitiesCache: { text: string; list: IdentityList } | null = null;
function recipientList(): RecipientList {
  const text = els.recipients.value;
  if (recipientsCache?.text !== text) recipientsCache = { text, list: parseRecipients(text) };
  return recipientsCache.list;
}
function identityList(): IdentityList {
  const text = els.identities.value;
  if (identitiesCache?.text !== text) identitiesCache = { text, list: parseIdentities(text) };
  return identitiesCache.list;
}

// ---------- settings (public keys and preferences only; never secrets) ----------

const STORE = "wsage.v1";
// /theme.js has set the stored theme already, before the page was drawn.
const isLight = () => document.documentElement.dataset.theme === "light";
function setLight(light: boolean) {
  document.documentElement.dataset.theme = light ? "light" : "dark";
  document.querySelector<HTMLMetaElement>('meta[name="theme-color"]')!.content = light ? "#fafafa" : "#111111";
}
setLight(isLight());
try {
  const s = JSON.parse(localStorage.getItem(STORE) ?? "{}");
  if (typeof s.recipients === "string") els.recipients.value = publicLinesOnly(s.recipients);
  if (typeof s.armor === "boolean") els.armor.checked = s.armor;
} catch {
  /* storage blocked or damaged: start fresh */
}
function saveSettings() {
  try {
    localStorage.setItem(STORE, JSON.stringify({ recipients: publicLinesOnly(els.recipients.value), armor: els.armor.checked, light: isLight() }));
  } catch {
    /* private mode etc. */
  }
}

// ---------- worker ----------

interface Pending {
  onProgress?: (n: number) => void;
  resolve: (m: WorkerOut) => void;
  dir?: FileSystemDirectoryHandle;
  writing?: string;
}
const waiting = new Map<number, Pending>();
let workerFailures = 0; // consecutive start-up failures, reset by any message from a worker
const WORKER_BROKEN = "The encryption worker couldn't start (was the site updated?). Reload the page.";
let worker: Worker | null = newWorker();
let currentJob = 0;

function failAll(message: string) {
  for (const [id, job] of waiting) job.resolve({ type: "error", id, message, cancelled: false });
  waiting.clear();
}

function newWorker(): Worker {
  const w = new Worker(new URL("./worker.ts", import.meta.url), { type: "module" });
  w.onmessage = (ev: MessageEvent<WorkerOut>) => {
    workerFailures = 0;
    const m = ev.data;
    const job = waiting.get(m.id);
    if (!job) return;
    if (m.type === "progress") job.onProgress?.(m.done);
    else if (m.type === "writing") job.writing = m.name;
    else {
      waiting.delete(m.id);
      job.resolve(m);
    }
  };
  w.onmessageerror = () => {
    if (worker === w) failAll("The browser couldn't pass the result back from the worker.");
  };
  w.onerror = (ev) => {
    if (worker !== w) return; // an old, replaced worker
    // A worker that failed to load or crashed is useless: fail what's waiting and start a fresh one,
    // but don't loop if the script itself can't load (e.g. a tab left open across a redeploy).
    w.terminate();
    workerFailures++;
    worker = workerFailures < 2 ? newWorker() : null;
    failAll(worker ? ev.message || "The encryption worker stopped unexpectedly." : WORKER_BROKEN);
  };
  return w;
}

let jobSeq = 1;
function runJob(job: Omit<FileJob, "id"> | Omit<TextJob, "id">, onProgress?: (n: number) => void): Promise<WorkerOut> {
  const id = jobSeq++;
  currentJob = id;
  return new Promise((resolve) => {
    if (!worker) {
      resolve({ type: "error", id, message: WORKER_BROKEN, cancelled: false });
      return;
    }
    waiting.set(id, { onProgress, resolve, dir: job.type === "file" ? job.dir : undefined });
    try {
      worker.postMessage({ ...job, id } as WorkerIn);
    } catch (err) {
      waiting.delete(id);
      resolve({ type: "error", id, message: err instanceof Error ? err.message : String(err), cancelled: false });
    }
  });
}

function cancelJob() {
  cancelRequested = true;
  const id = currentJob;
  worker?.postMessage({ type: "cancel", id } as WorkerIn);
  // scrypt can't be interrupted; if the worker doesn't answer soon, replace it.
  setTimeout(async () => {
    const job = waiting.get(id);
    if (!job) return;
    waiting.delete(id);
    worker?.terminate();
    worker = newWorker();
    // The killed worker couldn't clean up after itself.
    if (job.dir && job.writing) {
      const size = await fileSize(job.dir, job.writing);
      if (size !== null && size > 0) {
        // The browser only fills the file when a write completes: it finished just before the stop.
        job.resolve({ type: "file-done", id, savedAs: job.writing });
        return;
      }
      if (size === 0) await removeEmpty(job.dir, job.writing);
    }
    job.resolve({ type: "error", id, message: "cancelled", cancelled: true });
  }, 1500);
}

async function fileSize(dir: FileSystemDirectoryHandle, name: string): Promise<number | null> {
  try {
    return (await (await dir.getFileHandle(name)).getFile()).size;
  } catch {
    return null;
  }
}

/** Remove the empty placeholder; the killed worker's write lock may take a moment to go away. */
async function removeEmpty(dir: FileSystemDirectoryHandle, name: string) {
  for (let attempt = 0; attempt < 3; attempt++) {
    if ((await fileSize(dir, name)) !== 0) return;
    try {
      await dir.removeEntry(name);
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 500));
    }
  }
}

// ---------- files ----------

let addQueue: Promise<void> = Promise.resolve();
/** Adds run one after another, so two quick drops can't add the same file twice. */
function addFiles(files: File[]): Promise<void> {
  addQueue = addQueue.then(() => addFilesNow(files)).catch(() => {});
  return addQueue;
}

async function addFilesNow(files: File[]) {
  const key = (f: File) => `${f.name}|${f.size}|${f.lastModified}`;
  const known = new Set(entries.filter((e) => e.status !== "done").map((e) => key(e.file)));
  let unreadable = 0;
  let duplicates = 0;
  let added = 0;
  const modeBefore = filesMode();
  for (const file of files) {
    if (known.has(key(file))) {
      duplicates++;
      continue;
    }
    let head: Uint8Array;
    try {
      head = new Uint8Array(await file.slice(0, 256 * 1024).arrayBuffer());
    } catch {
      unreadable++;
      continue;
    }
    known.add(key(file));
    const kind = sniff(head);
    let info: HeaderInfo | null = null;
    if (kind === "age") info = inspectHeader(head);
    if (kind === "armored") info = inspectHeader(armoredHead(decodeText(head)));
    const utf16 = (head[0] === 0xff && head[1] === 0xfe) || (head[0] === 0xfe && head[1] === 0xff);
    entries.push({ id: nextId++, file, kind, info, status: "ready", done: 0, message: "", utf16 });
    added++;
  }
  // A method picked for encrypting says nothing about age files added later: choose from their headers again.
  if (filesMode() !== modeBefore) methodChosen = false;
  setTab("files"); // also picks the method
  if (unreadable) setHint(`${unreadable} file${unreadable === 1 ? "" : "s"} couldn't be read and ${unreadable === 1 ? "was" : "were"} left out.`, "err");
  else if (duplicates) setHint(added ? `${duplicates} file${duplicates === 1 ? " was" : "s were"} already in the list.` : "Already in the list.", "");
}

function mode(): "encrypt" | "decrypt" {
  if (tab === "text") return els.textInput.value.trimStart().startsWith(ARMOR_BEGIN) ? "decrypt" : "encrypt";
  return filesMode();
}

function filesMode(): "encrypt" | "decrypt" {
  // Finished files don't decide the mode, unless nothing else is left.
  const pending = entries.filter((e) => e.status !== "done");
  return (pending.length ? pending : entries).some((e) => e.kind !== "plain") ? "decrypt" : "encrypt";
}

/** The entries the button will process: in decrypt mode, plain files are skipped. */
function workItems(): Entry[] {
  const m = mode();
  return entries.filter((e) => e.status !== "done" && (m === "encrypt" || e.kind !== "plain"));
}

let textInfoCache: { text: string; info: HeaderInfo | null } | null = null;
function textInfo(): HeaderInfo | null {
  if (mode() !== "decrypt") return null;
  const text = els.textInput.value;
  if (textInfoCache?.text !== text) textInfoCache = { text, info: inspectHeader(armoredHead(text)) };
  return textInfoCache.info;
}

/** Pick Passphrase or Keys from what the input was encrypted with, unless the user chose. */
function autoMethod() {
  if (methodChosen || mode() !== "decrypt") return;
  const infos =
    tab === "text"
      ? [textInfo()].filter((i): i is HeaderInfo => i !== null)
      : entries.filter((e) => e.kind !== "plain" && e.status !== "done" && e.info).map((e) => e.info!);
  if (!infos.length) return;
  if (infos.every((i) => i.passphrase)) method = "passphrase";
  else if (infos.every((i) => !i.passphrase)) method = "keys";
}

// ---------- rendering ----------

function setTab(t: "files" | "text") {
  tab = t;
  els.tabFiles.setAttribute("aria-selected", String(t === "files"));
  els.tabText.setAttribute("aria-selected", String(t === "text"));
  els.tabFiles.tabIndex = t === "files" ? 0 : -1;
  els.tabText.tabIndex = t === "text" ? 0 : -1;
  els.panelFiles.hidden = t !== "files";
  els.panelText.hidden = t !== "text";
  autoMethod();
  render();
}

/** Everything, including the file list. Call when the list changes. */
function render() {
  renderList();
  renderControls();
}

/** Everything but the file list (which re-renders only when entries change). */
function renderControls() {
  const m = mode();
  const enc = m === "encrypt";
  els.modeTitle.textContent = enc ? "Encrypt with" : "Decrypt with";
  setRadio(els.mPass, method === "passphrase");
  setRadio(els.mKeys, method === "keys");
  els.mKeys.textContent = enc ? "Public keys" : "Secret keys";
  els.passBox.hidden = method !== "passphrase";
  els.pass2Box.hidden = !enc;
  els.pass2Note.hidden = !enc;
  els.passTools.hidden = !enc;
  if (els.pass1.type === "password") els.pass1.autocomplete = enc ? "new-password" : "current-password";
  els.keysEnc.hidden = !(method === "keys" && enc);
  els.keysDec.hidden = !(method === "keys" && !enc);
  els.armorOpt.hidden = !(enc && tab === "files");
  els.folderOpt.hidden = !(canStreamToFolder && tab === "files");
  els.options.hidden = els.armorOpt.hidden && els.folderOpt.hidden;
  els.textInput.classList.toggle("mono", tab === "text" && !enc);
  els.textOut.hidden = !(tab === "text" && textResultReady);
  els.fileActions.hidden = entries.length === 0 || busy;
  els.downloadAll.hidden = entries.filter((e) => e.url).length < 2;
  renderNotes();
  renderAction();
}

/** Radio-style buttons: checked state plus a roving tab stop. */
function setRadio(b: HTMLButtonElement, on: boolean) {
  b.setAttribute("aria-checked", String(on));
  b.tabIndex = on ? 0 : -1;
}

function renderList() {
  els.list.replaceChildren();
  const m = mode();
  for (const e of entries) {
    const li = document.createElement("li");
    const skipped = m === "decrypt" && e.kind === "plain" && e.status === "ready";
    li.className = "item";
    li.dataset.id = String(e.id);

    const main = document.createElement("div");
    const name = document.createElement("span");
    name.className = "name";
    name.textContent = e.file.name;
    name.title = e.file.name;
    const meta = document.createElement("span");
    meta.className = "note";
    const tag =
      e.kind === "plain"
        ? skipped ? "not encrypted" : ""
        : `age${e.kind === "armored" ? " (armored)" : ""}${e.info ? " · " + describeHeader(e.info) : ""}`;
    meta.textContent = [formatSize(e.file.size), tag].filter(Boolean).join(" · ");
    main.append(name, meta);

    li.append(main);
    if (e.status === "error" || (e.status === "done" && e.outName)) {
      const out = document.createElement("span");
      out.className = `note ${e.status === "error" ? "err" : ""}`;
      out.textContent = e.url ? `Result: ${e.outName}` : e.message;
      main.append(out);
    }
    const word = e.status === "error" ? "Failed" : e.status === "done" && !e.url ? "Done" : skipped ? "Skipped" : "";
    if (word) {
      const info = document.createElement("span");
      info.className = `info ${e.status === "error" ? "err" : ""}`;
      info.textContent = word;
      li.append(info);
    }
    if (e.status === "done" && e.url) {
      const a = document.createElement("a");
      a.className = "line-button download";
      a.href = e.url;
      a.download = e.outName ?? "";
      a.textContent = "Download";
      a.title = e.outName ?? "";
      a.onclick = () => {
        e.saved = true;
      };
      li.append(a);
    }
    if (!busy && e.status !== "working") {
      const x = document.createElement("button");
      x.className = "icon remove";
      x.type = "button";
      x.setAttribute("aria-label", `Remove ${e.file.name}`);
      x.title = "Remove";
      x.append($<HTMLTemplateElement>("close-icon").content.cloneNode(true));
      x.onclick = () => removeEntry(e);
      li.append(x);
    }
    if (e.status === "working") {
      const bar = document.createElement("progress");
      bar.max = Math.max(e.file.size, 1);
      bar.value = e.done;
      bar.setAttribute("aria-label", `Progress for ${e.file.name}`);
      li.append(bar);
    }
    els.list.append(li);
  }
  els.drop.classList.toggle("compact", entries.length > 0);
}

function removeEntry(e: Entry) {
  const index = entries.indexOf(e);
  entries = entries.filter((y) => y !== e);
  autoMethod();
  render();
  offerUndo(`Removed ${e.file.name}`, [e], index);
  // Keep keyboard focus nearby instead of losing it with the removed row.
  const next = els.list.querySelectorAll<HTMLButtonElement>("button.remove")[Math.min(index, entries.length - 1)];
  (next ?? els.fileInput).focus();
}

/** Removed files can come back for a moment; only then are their results let go. */
function offerUndo(text: string, removed: Entry[], index: number) {
  const undo = () => {
    entries.splice(Math.min(index, entries.length), 0, ...removed);
    autoMethod();
    render();
    els.list.querySelector<HTMLButtonElement>(`li[data-id="${removed[0].id}"] button.remove`)?.focus();
  };
  showMessage(text, undo, () => {
    for (const e of removed) if (e.url) URL.revokeObjectURL(e.url);
  });
}

function renderNotes() {
  const r = recipientList();
  const mix = mixProblem(r);
  if (r.issues.length) setNote(els.recipientsNote, `Line ${r.issues[0].line}: ${r.issues[0].problem}.`, "err");
  else if (mix) setNote(els.recipientsNote, mix, "err");
  else if (r.recipients.length)
    setNote(els.recipientsNote, `${r.recipients.length} key${r.recipients.length === 1 ? "" : "s"}${r.pq ? ", post-quantum" : ""}`, "ok");
  else setNote(els.recipientsNote, "", "");
  els.recipients.setAttribute("aria-invalid", String(r.issues.length > 0 || mix !== null));

  const ids = identityList();
  if (ids.issues.length) setNote(els.identitiesNote, `Line ${ids.issues[0].line}: ${ids.issues[0].problem}.`, "err");
  else if (ids.identities.length)
    setNote(els.identitiesNote, `${ids.identities.length} secret key${ids.identities.length === 1 ? "" : "s"}`, "ok");
  else setNote(els.identitiesNote, "", "");
  els.identities.setAttribute("aria-invalid", String(ids.issues.length > 0));
}

function setNote(el: HTMLElement, text: string, cls: string) {
  el.textContent = text;
  el.className = `note ${cls}`;
}

/** What's missing, in words; null when ready to go. */
function missing(): string | null {
  const m = mode();
  if (tab === "files") {
    if (!entries.length) return "Add files to start";
    const items = workItems();
    if (!items.length) return "Add more files, or clear the list.";
    if (m === "decrypt" && items.every((e) => needsUnsupportedKey(e.info))) return UNSUPPORTED;
    if (m === "decrypt" && items.every((e) => methodMismatch(e.info, method)))
      return method === "passphrase" ? "These files are encrypted to keys: choose Secret keys." : "These files use a passphrase: choose Passphrase.";
    if (m === "encrypt" && els.armor.checked && items.some((e) => e.file.size > ARMOR_LIMIT))
      return `"Save as text" works for files up to ${formatSize(ARMOR_LIMIT)}. Turn it off for larger files.`;
    const tooBig = items.find((e) => m === "decrypt" && e.kind === "armored" && e.file.size > armoredInputLimit(e));
    if (tooBig) return `${tooBig.file.name}: armored files over ${formatSize(armoredInputLimit(tooBig))} are too large to decrypt here.`;
  } else {
    if (!els.textInput.value) return "Type a message, or paste an encrypted one";
    if (m === "decrypt") {
      const info = textInfo();
      if (needsUnsupportedKey(info)) return UNSUPPORTED;
      const mismatch = methodMismatch(info, method);
      if (mismatch) return mismatch.replace("Encrypted", "This message is encrypted");
    }
  }
  if (method === "passphrase") {
    if (!els.pass1.value) return "Enter the passphrase.";
    if (/[\r\n]/.test(els.pass1.value)) return "The passphrase contains a line break.";
    if (m === "encrypt" && els.pass2.value !== els.pass1.value)
      return els.pass2.value ? "The passphrases don't match." : "Repeat the passphrase to confirm it.";
  } else if (m === "encrypt") {
    const r = recipientList();
    if (r.issues.length) return "Fix the public key list first.";
    if (mixProblem(r)) return "Use only post-quantum or only classic keys.";
    if (!r.recipients.length) return "Add at least one public key (age1...).";
  } else {
    const ids = identityList();
    if (ids.issues.length) return "Fix the secret key list first.";
    if (!ids.identities.length) return "Paste a secret key or load a key file.";
  }
  return null;
}

function renderAction() {
  const m = mode();
  const items = tab === "files" ? workItems() : [];
  const what = tab === "text" ? "text" : `${items.length} file${items.length === 1 ? "" : "s"}`;
  els.go.textContent = `${m === "encrypt" ? "Encrypt" : "Decrypt"} ${tab === "files" && !items.length ? "" : what}`.trim();
  els.go.hidden = busy;
  els.cancel.hidden = !busy;
  if (busy) return;
  const why = missing();
  els.go.disabled = why !== null;
  if (why !== null || !els.hint.dataset.sticky) {
    els.hint.textContent =
      why ??
      (m === "encrypt" && method === "passphrase" && els.pass1.value.length < 12 && !generatedPass
        ? "Ready. Tip: a short passphrase is easier to guess; consider a generated one."
        : "Ready.");
    els.hint.className = "hint";
    delete els.hint.dataset.sticky;
  }
}

function setHint(text: string, cls: "ok" | "err" | "" = "") {
  els.hint.textContent = text;
  els.hint.className = `hint ${cls}`;
  els.hint.dataset.sticky = "1";
}

/** While a job runs, nothing that feeds it can change. */
function setBusy(b: boolean) {
  busy = b;
  for (const el of [els.tabs, els.setup, els.drop]) el.inert = b;
  els.textInput.readOnly = b;
  els.keygenOpen.disabled = b;
  els.go.hidden = b;
  els.cancel.hidden = !b;
  // Keep keyboard focus in the action area: Cancel while running, then the button or the message.
  if (b) {
    busySince = performance.now();
    els.cancel.focus();
  }
  else if (document.activeElement === els.cancel || document.activeElement === document.body) focusAfterRun = true;
}
let focusAfterRun = false;
/** Called after the final render of a run, once the button's state is known. */
function restoreFocus() {
  if (!focusAfterRun) return;
  focusAfterRun = false;
  (els.go.disabled ? els.hint : els.go).focus();
}

// ---------- running ----------

function currentKeys(op: "encrypt" | "decrypt", m: Method): Keys {
  if (m === "passphrase") return { method: m, passphrase: els.pass1.value };
  if (op === "encrypt") return { method: m, recipients: recipientList().recipients };
  return { method: m, identities: identityList().identities };
}

let starting = false;
async function start() {
  // A second Enter while the first call waits (for adds or the folder picker) must not start another run.
  if (busy || starting) return;
  starting = true;
  try {
    await startNow();
  } finally {
    starting = false;
  }
}

async function startNow() {
  await addQueue; // files still being read join this run instead of landing in the middle of it
  if (busy || missing() !== null) return;
  // Everything the run depends on is read once, here.
  const op = mode();
  const m = method;
  const keys = currentKeys(op, m);
  const armor = els.armor.checked;
  const items = tab === "files" ? workItems() : [];
  if (op === "encrypt" && m === "keys") saveSettings();
  if (tab === "text") return runText(op, m, keys);

  let dir: FileSystemDirectoryHandle | undefined;
  if (canStreamToFolder && els.toFolder.checked) {
    try {
      dir = await (window as unknown as { showDirectoryPicker(o: object): Promise<FileSystemDirectoryHandle> }).showDirectoryPicker({ mode: "readwrite", id: "wsage-out" });
    } catch (err) {
      // AbortError: the user closed the picker. Anything else (e.g. the click's permission to open
      // a picker expired while files were still being read): say so instead of doing nothing.
      if (!(err instanceof DOMException && err.name === "AbortError"))
        setHint("Couldn't open the folder picker. Press the button again.", "err");
      return;
    }
  }

  setBusy(true);
  cancelRequested = false;
  // Forget errors from an earlier run, so files this run doesn't reach aren't shown as failed.
  for (const e of items) {
    e.status = "ready";
    e.message = "";
  }
  let ok = 0;
  let failed = 0;
  let stoppedEarly = false;
  render();
  for (const [i, e] of items.entries()) {
    if (cancelRequested) break;
    // Files that can't work with this method or in the browser are marked, not attempted.
    const skip = op === "decrypt" ? (needsUnsupportedKey(e.info) ? UNSUPPORTED : methodMismatch(e.info, m)) : null;
    if (skip) {
      e.status = "error";
      e.message = skip;
      failed++;
      continue;
    }
    e.status = "working";
    e.done = 0;
    renderList();
    setHint(`${op === "encrypt" ? "Encrypting" : "Decrypting"} ${items.length > 1 ? `${i + 1} of ${items.length}` : e.file.name}`);
    const outName = outputName(e.file.name, op);
    const res = await runJob(
      { type: "file", op, keys, armor: op === "encrypt" ? armor : e.kind === "armored", file: e.file, outName, dir },
      (n) => {
        e.done = n;
        const bar = els.list.querySelector<HTMLProgressElement>(`li[data-id="${e.id}"] progress`);
        if (bar) bar.value = n;
      },
    );
    if (res.type === "file-done") {
      e.status = "done";
      ok++;
      if (res.blob) {
        e.url = URL.createObjectURL(res.blob);
        e.outName = outName;
      } else {
        e.outName = res.savedAs;
        e.message = `Saved as ${res.savedAs}`;
      }
    } else if (res.type === "error") {
      if (res.cancelled) {
        e.status = "ready";
        break;
      }
      e.status = "error";
      e.message = friendlyError(res.message, m, op);
      failed++;
      // A wrong passphrase will be wrong for the next passphrase file too; don't make the user wait for each scrypt run.
      if (op === "decrypt" && m === "passphrase" && e.info?.passphrase && /Wrong passphrase/.test(e.message)) {
        stoppedEarly = true;
        break;
      }
    }
    renderList();
  }
  setBusy(false);
  const left = items.filter((e) => e.status === "ready").length;
  render();
  if (cancelRequested) setHint(`Cancelled. ${ok} done${left ? `, ${left} not processed` : ""}.`, "err");
  else if (stoppedEarly) setHint("Wrong passphrase. Fix it and try again; the remaining files weren't touched.", "err");
  else if (failed) setHint(`${ok} done, ${failed} failed. What went wrong is in the list.`, "err");
  else setHint(dir ? `Done: ${ok} saved to the folder you chose.` : `Done: ${ok} ready to download.`, "ok");
  const single = !dir && ok === 1 && !failed ? els.list.querySelector<HTMLAnchorElement>("a.download") : null;
  if (single && focusAfterRun) {
    focusAfterRun = false;
    single.focus();
  } else restoreFocus();
}

async function runText(op: "encrypt" | "decrypt", m: Method, keys: Keys) {
  setBusy(true);
  cancelRequested = false;
  textResultReady = false;
  renderControls();
  setHint(op === "encrypt" ? "Encrypting" : "Decrypting");
  const res = await runJob({ type: "text", op, keys, text: els.textInput.value });
  setBusy(false);
  renderControls();
  if (cancelRequested || (res.type === "error" && res.cancelled)) {
    setHint("Cancelled.", "err");
  } else if (res.type === "text-done") {
    textResult = { text: res.text, blob: res.blob, name: op === "encrypt" ? "message.age" : res.blob ? "decrypted.bin" : "message.txt" };
    els.textResult.value = res.text ?? "";
    els.textResult.classList.toggle("mono", op === "encrypt");
    els.textResultField.hidden = res.text === undefined;
    els.textCopy.hidden = res.text === undefined;
    els.textOutLabel.textContent = op === "encrypt" ? "Encrypted message, safe to send" : "Decrypted message";
    textResultReady = true;
    renderControls();
    if (res.blob) setHint("Decrypted, but it's a file, not text. Download it below.", "ok");
    else setHint(op === "encrypt" ? "Encrypted. Copy it below." : "Decrypted.", "ok");
  } else if (res.type === "error") {
    setHint(friendlyError(res.message, m, op), "err");
  }
  if (focusAfterRun && !els.textOut.hidden) {
    focusAfterRun = false;
    (els.textCopy.hidden ? els.textDownload : els.textCopy).focus();
  } else restoreFocus();
}

function download(url: string, name: string) {
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
}

// ---------- key generation ----------

const kg = {
  dialog: $<HTMLDialogElement>("keygen"),
  classic: $<HTMLButtonElement>("kg-classic"),
  pq: $<HTMLButtonElement>("kg-pq"),
  typeNote: $("kg-type-note"),
  result: $("kg-result"),
  pub: $<HTMLInputElement>("kg-public"),
  sec: $<HTMLInputElement>("kg-secret"),
  reveal: $<HTMLButtonElement>("kg-reveal"),
  copy: $<HTMLButtonElement>("kg-copy"),
  download: $<HTMLButtonElement>("kg-download"),
  warning: $("kg-warning"),
  useEnc: $<HTMLButtonElement>("kg-use-enc"),
  useDec: $<HTMLButtonElement>("kg-use-dec"),
  generate: $<HTMLButtonElement>("kg-generate"),
};
let kgPq = false;
let kgPair: { identity: string; recipient: string } | null = null;

function renderKeygen() {
  setRadio(kg.classic, !kgPq);
  setRadio(kg.pq, kgPq);
  kg.typeNote.textContent = kgPq
    ? "Also safe from future quantum computers. Needs age 1.3 or newer."
    : "Works with every age app.";
  kg.result.hidden = !kgPair;
  kg.generate.textContent = kgPair ? "Generate another" : "Generate";
  kg.generate.classList.toggle("strong", !kgPair); // then downloading is what matters
}

async function generateKey() {
  const identity = kgPq ? await generateHybridIdentity() : await generateX25519Identity();
  const recipient = await identityToRecipient(identity);
  if (!kg.dialog.open) return; // closed meanwhile: don't leave a secret key behind
  kgPair = { identity, recipient };
  kg.warning.hidden = false;
  kg.pub.value = kgPair.recipient;
  kg.sec.value = kgPair.identity;
  kg.sec.type = "password";
  kg.reveal.textContent = "Show";
  kg.reveal.setAttribute("aria-pressed", "false");
  renderKeygen();
}

/** Close the dialog without leaving a secret key sitting in the DOM. */
function closeKeygen() {
  kgPair = null;
  kg.pub.value = kg.sec.value = "";
  renderKeygen();
  if (kg.dialog.open) kg.dialog.close();
}

// ---------- events ----------

els.tabFiles.onclick = () => setTab("files");
els.tabText.onclick = () => setTab("text");
for (const t of [els.tabFiles, els.tabText])
  t.onkeydown = (ev) => {
    if (ev.key === "ArrowRight" || ev.key === "ArrowLeft") {
      setTab(tab === "files" ? "text" : "files");
      (tab === "files" ? els.tabFiles : els.tabText).focus();
    }
  };

els.fileInput.onchange = () => {
  const files = Array.from(els.fileInput.files ?? []);
  els.fileInput.value = "";
  if (!busy && files.length) void addFiles(files);
};

// Drop anywhere on the page.
let dragDepth = 0;
window.addEventListener("dragenter", (ev) => {
  if (!ev.dataTransfer?.types.includes("Files")) return;
  dragDepth++;
  document.body.classList.add("dragging");
});
window.addEventListener("dragleave", () => {
  dragDepth = Math.max(0, dragDepth - 1);
  if (!dragDepth) document.body.classList.remove("dragging");
});
window.addEventListener("dragover", (ev) => {
  if (ev.dataTransfer?.types.includes("Files")) ev.preventDefault();
});
window.addEventListener("drop", (ev) => {
  dragDepth = 0;
  document.body.classList.remove("dragging");
  if (!ev.dataTransfer?.types.includes("Files")) return;
  ev.preventDefault();
  if (busy) return;
  // Folders arrive as file items too; webkitGetAsEntry tells them apart.
  const files: File[] = [];
  let folders = 0;
  for (const item of Array.from(ev.dataTransfer.items)) {
    if (item.kind !== "file") continue;
    if (item.webkitGetAsEntry?.()?.isDirectory) {
      folders++;
      continue;
    }
    const f = item.getAsFile();
    if (f) files.push(f);
  }
  void addFiles(files).then(() => {
    if (folders) setHint(`${folders} folder${folders === 1 ? " was" : "s were"} skipped: drop the files inside instead.`, "err");
  });
});

els.clear.onclick = () => {
  const removed = entries;
  entries = [];
  methodChosen = false;
  delete els.hint.dataset.sticky;
  render();
  els.fileInput.focus();
  offerUndo("List cleared", removed, 0);
};
els.downloadAll.onclick = () => {
  entries.filter((e) => e.url).forEach((e, i) => setTimeout(() => {
    if (!e.url || !entries.includes(e)) return; // removed meanwhile
    download(e.url, e.outName!);
    e.saved = true;
  }, i * 400));
};

function chooseMethod(m: Method) {
  method = m;
  methodChosen = true;
  onEdit();
}
els.mPass.onclick = () => chooseMethod("passphrase");
els.mKeys.onclick = () => chooseMethod("keys");
for (const b of [els.mPass, els.mKeys])
  b.onkeydown = (ev) => {
    if (ev.key === "ArrowRight" || ev.key === "ArrowLeft") {
      chooseMethod(method === "passphrase" ? "keys" : "passphrase");
      (method === "passphrase" ? els.mPass : els.mKeys).focus();
    }
  };

const onEdit = () => {
  delete els.hint.dataset.sticky;
  renderControls();
};
els.pass1.oninput = () => {
  generatedPass = false;
  els.passCopy.hidden = true;
  onEdit();
};
els.pass2.oninput = onEdit;
// Told when the field is left, not with each letter.
const checkRepeat = () => {
  const wrong = els.pass2.value !== "" && els.pass2.value !== els.pass1.value;
  els.pass2Note.textContent = wrong ? "The passphrases are not the same" : "";
  els.pass2.setAttribute("aria-invalid", String(wrong));
};
els.pass1.addEventListener("change", checkRepeat);
els.pass2.addEventListener("change", checkRepeat);
for (const input of [els.pass1, els.pass2])
  input.addEventListener("input", () => {
    if (els.pass2.value === els.pass1.value) checkRepeat();
  });
let lastTextMode = mode();
els.textInput.oninput = () => {
  textResultReady = false;
  // Pasting an armored message switches to decrypt; pick the method from its header.
  if (mode() !== lastTextMode) methodChosen = false;
  lastTextMode = mode();
  autoMethod();
  onEdit();
};
els.recipients.oninput = onEdit;
els.recipients.onchange = saveSettings;
els.identities.oninput = onEdit;
els.armor.onchange = () => {
  saveSettings();
  onEdit();
};
els.toFolder.onchange = onEdit;
for (const input of [els.pass1, els.pass2])
  input.onkeydown = (ev) => {
    if (ev.key === "Enter") void start();
  };

function showPassphrase(show: boolean) {
  for (const input of [els.pass1, els.pass2]) {
    input.type = show ? "text" : "password";
    // A visible passphrase is a plain text field: keep it out of autofill and form-restore data.
    input.autocomplete = show ? "off" : input === els.pass2 || mode() === "encrypt" ? "new-password" : "current-password";
  }
  els.passShow.setAttribute("aria-pressed", String(show));
  els.passShow.setAttribute("aria-label", show ? "Hide passphrase" : "Show passphrase");
  els.passShow.title = show ? "Hide passphrase" : "Show passphrase";
}
els.passShow.onclick = () => showPassphrase(els.pass1.type === "password");
els.passGen.onclick = () => {
  const p = generatePassphrase();
  els.pass1.value = els.pass2.value = p;
  checkRepeat();
  showPassphrase(true);
  generatedPass = true;
  els.passCopy.hidden = false;
  onEdit();
  setHint("Generated. Copy it and keep it somewhere safe: without it the files can't be decrypted.", "ok");
};
els.passCopy.onclick = () => copy(els.pass1.value);

els.identitiesShow.onclick = () => {
  const show = els.identities.classList.toggle("masked") === false;
  els.identitiesShow.textContent = show ? "Hide keys" : "Show keys";
  els.identitiesShow.setAttribute("aria-pressed", String(show));
};

async function copy(text: string) {
  try {
    await navigator.clipboard.writeText(text);
    showMessage("Copied");
  } catch {
    showMessage("Could not copy. Select the text and copy it by hand.");
  }
}

let auxTarget: "recipients" | "identities" = "recipients";
els.recipientsLoad.onclick = () => {
  auxTarget = "recipients";
  els.aux.click();
};
els.identitiesLoad.onclick = () => {
  auxTarget = "identities";
  els.aux.click();
};
els.aux.onchange = async () => {
  const f = els.aux.files?.[0];
  els.aux.value = "";
  if (!f || busy) return;
  if (f.size > 1024 * 1024) {
    setHint("That file is too large to be a key file.", "err");
    return;
  }
  let text: string;
  try {
    text = decodeText(new Uint8Array(await f.arrayBuffer())).trim();
  } catch {
    setHint("That file couldn't be read.", "err");
    return;
  }
  const box = auxTarget === "recipients" ? els.recipients : els.identities;
  box.value = box.value.trim() ? `${box.value.trim()}\n# ${f.name}\n${text}` : `# ${f.name}\n${text}`;
  if (auxTarget === "recipients") saveSettings();
  onEdit();
};

els.go.onclick = () => void start();
// Focus jumps to Cancel when a run starts; a held or double-pressed Enter must not cancel it.
let busySince = 0;
els.cancel.onkeydown = (ev) => {
  if (ev.repeat) ev.preventDefault();
};
els.cancel.onclick = () => {
  if (performance.now() - busySince < 400) return;
  cancelJob();
};
els.textCopy.onclick = () => {
  if (textResult.text !== undefined) void copy(textResult.text);
};
els.textDownload.onclick = () => {
  const blob = textResult.blob ?? new Blob([textResult.text ?? ""], { type: "text/plain" });
  const url = URL.createObjectURL(blob);
  download(url, textResult.name);
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
};

menuButton($("more"), () => [
  {
    text: "Light theme",
    checked: isLight(),
    action() {
      setLight(!isLight());
      saveSettings();
    },
  },
  { text: "How it works", action: () => $("about").scrollIntoView() },
  { text: "Source code", action: () => void window.open("https://github.com/t0ma5/wsage", "_blank", "noopener") },
]);

els.keygenOpen.onclick = () => {
  renderKeygen();
  kg.dialog.showModal();
};
kg.classic.onclick = () => {
  kgPq = false;
  renderKeygen();
};
kg.pq.onclick = () => {
  kgPq = true;
  renderKeygen();
};
for (const b of [kg.classic, kg.pq])
  b.onkeydown = (ev) => {
    if (ev.key === "ArrowRight" || ev.key === "ArrowLeft") {
      kgPq = !kgPq;
      renderKeygen();
      (kgPq ? kg.pq : kg.classic).focus();
    }
  };
kg.generate.onclick = () => void generateKey();
kg.copy.onclick = () => copy(kg.pub.value);
kg.reveal.onclick = () => {
  const show = kg.sec.type === "password";
  kg.sec.type = show ? "text" : "password";
  kg.reveal.textContent = show ? "Hide" : "Show";
  kg.reveal.setAttribute("aria-pressed", String(show));
};
kg.download.onclick = () => {
  if (!kgPair) return;
  const url = URL.createObjectURL(new Blob([keyFile(kgPair.identity, kgPair.recipient)], { type: "text/plain" }));
  download(url, "age-key.txt");
  kg.warning.hidden = true;
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
};
kg.useEnc.onclick = () => {
  if (!kgPair) return;
  const v = els.recipients.value.trim();
  els.recipients.value = v ? `${v}\n${kgPair.recipient}` : kgPair.recipient;
  saveSettings();
  method = "keys";
  methodChosen = true;
  onEdit();
  // The box stays open: closing it now would lose a secret key that isn't downloaded yet.
  showMessage("Added to your public keys");
};
kg.useDec.onclick = () => {
  if (!kgPair) return;
  const v = els.identities.value.trim();
  els.identities.value = v ? `${v}\n${kgPair.identity}` : kgPair.identity;
  method = "keys";
  methodChosen = true;
  closeKeygen();
  onEdit();
};
$("kg-close").onclick = closeKeygen;
kg.dialog.addEventListener("cancel", closeKeygen); // Esc
kg.dialog.addEventListener("close", () => {
  // This event arrives late: if the dialog was opened again meanwhile, it must not wipe the new key.
  if (!kg.dialog.open) closeKeygen();
});

// Leaving with results not yet downloaded loses them.
window.addEventListener("beforeunload", (ev) => {
  if (busy || entries.some((e) => e.url && !e.saved)) ev.preventDefault();
});

render();
