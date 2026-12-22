import assert from "node:assert/strict";
import { mkdtemp, readdir, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { renamed } from "./npm-test-headers.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const { RarArchive, RarWriter } = await import(
  pathToFileURL(path.join(here, "..", "npm", "node", "index.js")));

let passed = 0;
const temporary = await mkdtemp(path.join(os.tmpdir(), "rars-members-"));
let directories = 0;
const fresh = () => path.join(temporary, `out-${directories++}`);

async function check(name, body) {
  await body();
  passed += 1;
  console.log(`  ok  ${name}`);
}

// Two members named same.txt, holding "first" and "second", with big.bin between them.
async function repeated(options) {
  const writer = new RarWriter({ version: "rar50", ...options })
    .add("same.txt", "first").add("big.bin", new Uint8Array(5000).fill(7)).add("qqqq.txt", "second");
  if (options.volumeSize === undefined) return renamed(await writer.bytes(), "qqqq.txt", "same.txt");
  const parts = await writer.volumes();
  assert.ok(parts.length > 1);
  parts.push(renamed(parts.pop(), "qqqq.txt", "same.txt"));
  return parts;
}

async function extractsEach(archive, options) {
  assert.deepEqual(archive.entries.map((entry) => entry.name), ["same.txt", "big.bin", "same.txt"]);
  for (const [index, data] of [[0, "first"], [2, "second"]]) {
    for (const overwrite of [false, true]) {
      const out = fresh();
      const events = [];
      const onProgress = (event) => events.push(event);
      const file = await archive.entries[index].extract(out, { ...options, overwrite, onProgress });
      assert.equal(file, path.join(out, "same.txt"));
      assert.equal(await readFile(file, "utf8"), data);
      assert.deepEqual(await readdir(out), ["same.txt"]);
      const totals = new Set(events.map((event) => event.total).filter((total) => total > 0));
      assert.deepEqual([...totals], [data.length]);
    }
  }
  const out = fresh();
  assert.deepEqual(await archive.extractAll(out, { ...options, members: [archive.entries[2], "big.bin"] }),
    ["big.bin", "same.txt"].map((name) => path.join(out, name)));
  assert.equal(await readFile(path.join(out, "same.txt"), "utf8"), "second");
}

try {
  for (const settings of [{ level: 0 }, { level: 3, solid: true }, { level: 0, volumeSize: 2000 }]) {
    for (const salvage of [false, true]) {
      await check(`one of two entries with a name extracts alone: ${JSON.stringify({ ...settings, salvage })}`, async () => {
        await extractsEach(await RarArchive.open(await repeated(settings), { salvage }));
      });
    }
  }

  await check("a selection reads no volume past its last member", async () => {
    const parts = await repeated({ level: 0, volumeSize: 2000 });
    const archive = await RarArchive.open(parts[0]);
    let pulled = 0;
    function* volumes() {
      for (const part of parts.slice(1)) {
        pulled += 1;
        yield part;
      }
    }
    const [file] = await archive.extractAll(fresh(), { members: [archive.entries[0]], volumes: volumes() });
    assert.equal(await readFile(file, "utf8"), "first");
    assert.equal(pulled, 0);
    assert.deepEqual(await archive.extractAll(fresh(), { members: [] }), []);
  });
} finally {
  await rm(temporary, { recursive: true, force: true });
}

console.log(`${passed} member selection checks passed`);
