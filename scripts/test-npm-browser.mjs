// Test how the browser entry starts its worker, without a browser or the WASM build.
import assert from "node:assert/strict";
import { resolveObjectURL } from "node:buffer";
import { readFile } from "node:fs/promises";

const source = (name) => readFile(new URL(`../npm-src/${name}`, import.meta.url), "utf8");
const moduleUrl = (text) => `data:text/javascript;base64,${Buffer.from(text).toString("base64")}`;
const settle = () => new Promise((resolve) => setImmediate(resolve));

// Each load is a module of its own, though its text may be one loaded before.
let loads = 0;
const load = (text) => import(`${moduleUrl(text)}#${++loads}`);

const workerSource = (await source("browser-worker.js"))
  .replace("./worker-engine.js", moduleUrl(await source("worker-engine.js")))
  .replace("./wasm/rars_wasm.js", moduleUrl(`
    export default () => globalThis.wasmReady;
    export const isRarFile = (bytes) => bytes[0] === 1;
  `));

for (const fails of [false, true]) {
  let ready;
  globalThis.wasmReady = new Promise((resolve, reject) => { ready = fails ? reject : resolve; });
  const replies = [];
  const reported = [];
  globalThis.reportError = (error) => reported.push(error);
  globalThis.self = Object.assign(new EventTarget(), {
    postMessage(message) { if (!message.progress) replies.push(message); },
  });
  const send = (id, byte) => self.dispatchEvent(new MessageEvent("message", {
    data: { id, operation: "probe", payload: { sources: [new Uint8Array([byte])] } },
  }));

  // Never settles if the worker waits for the WASM before it listens.
  await load(workerSource);
  send(1, 1);
  send(2, 0);
  await settle();
  assert.deepEqual(replies, []);
  const error = new Error("no WASM");
  ready(error);
  await settle();
  if (fails) {
    assert.deepEqual(reported, [error, error]);
    assert.deepEqual(replies, []);
  } else {
    send(3, 1);
    await settle();
    assert.deepEqual(reported, []);
    assert.deepEqual(replies, [{ id: 1, result: true }, { id: 2, result: false }, { id: 3, result: true }]);
  }
}
for (const name of ["wasmReady", "reportError", "self"]) delete globalThis[name];
console.log("npm browser worker startup checks passed");

const indexSource = (await source("browser-index.js"))
  .replace("./api.js", moduleUrl(await source("api.js")))
  .replace("./client.js", moduleUrl(await source("client.js")));

// Vite inlines a small file named by `new URL` as a data: URL, except in `new Worker(new URL(...))`.
const inlined = (text) => text.replace(
  /(?<!new Worker\()new URL\("\.\/worker\.js", import\.meta\.url\)/g, 'new URL("data:text/javascript,")');

globalThis.location = { origin: "https://page.example" };
for (const [origin, bundle, bootstrapped] of [
  ["https://page.example", (text) => text, false],
  ["https://page.example", inlined, false],
  ["https://cdn.example", (text) => text, true],
]) {
  let script;
  globalThis.Worker = class extends EventTarget {
    constructor(url) { super(); script = new URL(url); }
    postMessage({ id }) { this.dispatchEvent(new MessageEvent("message", { data: { id, result: true } })); }
    terminate() {}
  };
  const { isRarFile } = await load(bundle(indexSource)
    .replaceAll("import.meta.url", JSON.stringify(`${origin}/rars/index.js`)));
  assert.equal(await isRarFile(new Uint8Array([1])), true);
  const worker = `${origin}/rars/worker.js`;
  if (bootstrapped) {
    assert.equal(script.protocol, "blob:");
    assert.equal(await resolveObjectURL(script.href).text(), `import "${worker}";`);
  } else {
    assert.equal(script.href, worker);
  }
}
for (const name of ["location", "Worker"]) delete globalThis[name];
console.log("npm browser worker URL checks passed");
