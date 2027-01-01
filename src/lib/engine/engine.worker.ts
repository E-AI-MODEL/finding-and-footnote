// Runs the unmodified NGBSE research engine (Python) in this browser, via Pyodide (CPython on WebAssembly).
// The engine files come from GitHub at the pinned commit and are refused unless their SHA-256 matches
// the manifest. The integration layer (backend/sil_explorer) is bundled from this repository.
import { manifest, type EngineFile } from "./manifest";
import type { FromWorker, ToWorker } from "./protocol";
import { proxiedHosts, metadataPath } from "../source-proxy";

const PYODIDE = "https://cdn.jsdelivr.net/pyodide/v314.0.8/full/";
const KEPT_HEADERS = ["link", "x-ratelimit-remaining", "x-ratelimit-reset", "retry-after", "last-modified", "etag", "date", "content-type"];

const GITHUB_HOST = "api.github.com"; // read through the owner's GitHub connection, which has far more room than a visitor
let githubDirect = false; // set when that connection is not available: the engine then reads GitHub itself

const layer = import.meta.glob<string>("../../../backend/sil_explorer/*.py", { query: "?raw", import: "default", eager: true });

type Pyodide = {
  FS: { mkdirTree(path: string): void; writeFile(path: string, data: Uint8Array | string): void };
  runPythonAsync(code: string): Promise<unknown>;
};
type PyodideModule = { loadPyodide(options: { indexURL: string }): Promise<Pyodide> };

function isPyodideModule(value: unknown): value is PyodideModule {
  return typeof value === "object" && value !== null && "loadPyodide" in value && typeof value.loadPyodide === "function";
}

function isToWorker(value: unknown): value is ToWorker {
  return typeof value === "object" && value !== null && "kind" in value && typeof value.kind === "string";
}

const port: { postMessage(message: FromWorker): void } = self;

/** One blocking GET, as the engine expects. Only the engine's own allowlisted addresses reach this. */
function syncFetch(url: string, headersJson: string) {
  const failed = { status: 0, headers: "{}", url, body: new Uint8Array() };
  try {
    const target = new URL(url);
    const viaGithub = target.hostname === GITHUB_HOST && !githubDirect;
    const proxied = proxiedHosts.has(target.hostname) || viaGithub || (target.hostname === "raw.githubusercontent.com" && target.pathname === metadataPath);
    const xhr = new XMLHttpRequest();
    const address = viaGithub
      ? `/api/github?u=${encodeURIComponent(target.pathname + target.search)}`
      : proxied
        ? `/api/source?${new URLSearchParams({ host: target.hostname, path: target.pathname, query: target.search.slice(1) })}`
        : target.href;
    xhr.open("GET", address, false);
    xhr.responseType = "arraybuffer";
    xhr.timeout = 25_000;
    const wanted: unknown = JSON.parse(headersJson);
    if (typeof wanted === "object" && wanted !== null) {
      for (const [name, value] of Object.entries(wanted)) {
        if (typeof value === "string" && (!proxied || name === "Accept")) xhr.setRequestHeader(name, value);
      }
    }
    xhr.send();
    if (viaGithub && (xhr.status === 503 || xhr.status === 0)) {
      githubDirect = true;
      return syncFetch(url, headersJson);
    }
    const headers: Record<string, string> = {};
    for (const name of KEPT_HEADERS) {
      const value = xhr.getResponseHeader(name);
      if (value !== null) headers[name] = value;
    }
    const body: unknown = xhr.response;
    return {
      status: xhr.status,
      headers: JSON.stringify(headers),
      // A different final address means a redirect was followed; the engine refuses those.
      url: proxied || xhr.responseURL === target.href ? url : xhr.responseURL,
      body: body instanceof ArrayBuffer ? new Uint8Array(body) : new Uint8Array(),
    };
  } catch {
    return failed;
  }
}

function hex(buffer: ArrayBuffer): string {
  return Array.from(new Uint8Array(buffer), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** Keeps the engine files between visits. A browser that keeps nothing may refuse this at once. */
async function keptFiles(): Promise<Cache | null> {
  try {
    return await caches.open(`ngbse-${manifest.commit}`);
  } catch {
    return null;
  }
}

async function verified(file: EngineFile): Promise<Uint8Array> {
  const url = `https://raw.githubusercontent.com/${manifest.repository}/${manifest.commit}/${file.path.split("/").map(encodeURIComponent).join("/")}`;
  const cache = await keptFiles();
  const stored = await cache?.match(url);
  const response = stored ?? (await fetch(url));
  if (!response.ok) throw new Error(`engine file not available: ${file.path}`);
  const copy = stored ? null : response.clone();
  const data = await response.arrayBuffer();
  if (hex(await crypto.subtle.digest("SHA-256", data)) !== file.sha256) {
    await cache?.delete(url);
    throw new Error(`engine file does not match the pinned commit: ${file.path}`);
  }
  if (copy) await cache?.put(url, copy).catch(() => undefined);
  return new Uint8Array(data);
}

async function install(py: Pyodide, files: EngineFile[]) {
  const loaded = await Promise.all(files.map(async (file) => ({ file, data: await verified(file) })));
  for (const { file, data } of loaded) {
    const path = `/ngbse/${file.path}`;
    py.FS.mkdirTree(path.slice(0, path.lastIndexOf("/")));
    py.FS.writeFile(path, data);
  }
}

const host = {
  fetch: syncFetch,
  emit(status: string, finding?: string | null) {
    port.postMessage({ kind: "status", id: host.id, status, finding: finding ?? null });
  },
  note(text: string) {
    port.postMessage({ kind: "note", n: host.n, text });
  },
  /** The open questions of a Discovery, for the next one. Python hands over a copy of its bytes. */
  keep(state: string, journal: Uint8Array) {
    port.postMessage({ kind: "carry", id: host.id, state, journal });
  },
  n: 0,
  id: "",
  scope: "",
  created: "",
  carryState: "",
  carryJournal: new Uint8Array() as Uint8Array,
  carryOnly: "",
  question: "",
  out: "",
};

async function boot(): Promise<Pyodide> {
  const loader: unknown = await import(/* @vite-ignore */ `${PYODIDE}pyodide.mjs`);
  if (!isPyodideModule(loader)) throw new Error("Python runtime did not load");
  const py = await loader.loadPyodide({ indexURL: PYODIDE });
  await install(py, manifest.engine);
  py.FS.mkdirTree("/app/sil_explorer");
  for (const [path, source] of Object.entries(layer)) {
    py.FS.writeFile(`/app/sil_explorer/${path.slice(path.lastIndexOf("/") + 1)}`, source);
  }
  Object.assign(self, { silHost: host });
  await py.runPythonAsync(
    'import os, sys\nos.environ["NGBSE_ROOT"] = "/ngbse"\nsys.path.insert(0, "/app")\nsys.dont_write_bytecode = True\nfrom sil_explorer import browser\n',
  );
  return py;
}

let engine: Promise<Pyodide> | null = null;
let historyReady = false;

function ready(): Promise<Pyodide> {
  engine ??= boot().catch((error: unknown) => {
    console.error("The research engine could not be loaded", error);
    port.postMessage({ kind: "down" });
    throw error;
  });
  return engine;
}

async function handle(message: ToWorker) {
  if (message.kind === "run") {
    try {
      const py = await ready();
      host.id = message.id;
      host.scope = message.scope;
      host.created = message.created;
      host.carryState = message.earlier?.state ?? "";
      host.carryJournal = message.earlier?.journal ?? new Uint8Array();
      host.carryOnly = message.earlier?.only ?? "";
      await py.runPythonAsync(
        'from js import silHost\nfrom sil_explorer import browser\nbrowser.run(silHost.id, silHost.scope, silHost.created, "/runs", silHost.fetch, silHost.emit, **browser.earlier_from(silHost))\n',
      );
    } catch (error) {
      console.error(error);
    }
    port.postMessage({ kind: "ended", id: message.id });
    return;
  }
  let py: Pyodide;
  try {
    py = await ready();
    if (message.kind === "history" && !historyReady) {
      await install(py, manifest.history);
      historyReady = true;
    }
  } catch (error) {
    console.error(error);
    port.postMessage({ kind: "reply", n: message.n, ok: false, reason: "failed" });
    return;
  }
  try {
    if (message.kind === "scope") {
      host.question = message.question;
      await py.runPythonAsync("from js import silHost\nfrom sil_explorer import browser\nsilHost.out = browser.scope_of(silHost.question)\n");
      host.question = "";
    } else if (message.kind === "trace") {
      host.question = message.request;
      host.n = message.n;
      await py.runPythonAsync('from js import silHost\nfrom sil_explorer import browser\nsilHost.out = browser.trace_of(silHost.question, "/runs", silHost.fetch, silHost.note)\n');
      host.question = "";
    } else {
      await py.runPythonAsync("from js import silHost\nfrom sil_explorer import browser\nsilHost.out = browser.history_json()\n");
    }
    port.postMessage({ kind: "reply", n: message.n, ok: true, value: host.out });
  } catch (error) {
    host.question = "";
    if (message.kind === "trace") console.error(error);
    // The only expected failure here is an unusable question (ValueError in the interpreter).
    port.postMessage({ kind: "reply", n: message.n, ok: false, reason: message.kind === "scope" ? "rejected" : "failed" });
  }
}

let queue: Promise<void> = Promise.resolve();
self.addEventListener("message", (event: MessageEvent<unknown>) => {
  const message = event.data;
  if (isToWorker(message)) queue = queue.then(() => handle(message));
});
void ready().catch(() => undefined); // said with "down"
