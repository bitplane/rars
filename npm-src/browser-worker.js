import init, * as wasm from "./wasm/rars_wasm.js";
import { startWorker } from "./worker-engine.js";

// Not a top-level await: a request that arrives before anything listens is lost.
const ready = init();

startWorker({
  onMessage(callback) {
    self.addEventListener("message", async (event) => {
      try {
        await ready;
      } catch (error) {
        // An unhandled rejection wouldn't reach the page; this is an error event on the worker.
        reportError(error);
        return;
      }
      callback(event.data);
    });
  },
  post(message, transfers = []) { self.postMessage(message, transfers); },
}, wasm, {
  readFile() { throw new Error("filesystem input is only available in Node"); },
  readPrefix() { throw new Error("filesystem input is only available in Node"); },
  readVolume() { throw new Error("filesystem input is only available in Node"); },
  extractor() { throw new Error("filesystem output is only available in Node"); },
  writeAtomic() { throw new Error("filesystem output is only available in Node"); },
  writeVolumes() { throw new Error("filesystem output is only available in Node"); },
});
