import assert from "node:assert/strict";
import { mkdtemp, readdir, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const { RarArchive, RarWriter } = await import(
  pathToFileURL(path.join(here, "..", "npm", "node", "index.js")));

function member(seed, size) {
  const bytes = new Uint8Array(size);
  let state = seed + 1;
  for (let index = 0; index < size; index++) {
    state = (Math.imul(state, 1103515245) + 12345) >>> 0;
    bytes[index] = state >>> 24;
  }
  return bytes;
}

async function onDisk(root) {
  const entries = await readdir(root, { recursive: true, withFileTypes: true });
  return entries.filter((entry) => !entry.isDirectory())
    .map((entry) => path.join(entry.parentPath, entry.name)).sort();
}

async function inScratch(name, run) {
  const directory = await mkdtemp(path.join(os.tmpdir(), `rars-stopped-${name}-`));
  try {
    await run(directory);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

async function stopsWithWrittenOnDisk(directory, extraction, check) {
  let thrown;
  await assert.rejects(extraction, (error) => {
    thrown = error;
    return check(error);
  });
  assert.deepEqual([...thrown.written].sort(), await onDisk(directory));
  return thrown.written;
}

await inScratch("abort", async (root) => {
  const writer = new RarWriter({ version: "rar50", level: 0, volumeSize: 64 * 1024 });
  for (let index = 0; index < 6; index++) writer.add(`d/m${index}.bin`, member(index, 30_000));
  const parts = await writer.volumes();
  assert.ok(parts.length > 2);
  const archive = await RarArchive.open(parts[0]);
  const controller = new AbortController();
  async function* arriving() {
    controller.abort();
    yield* parts.slice(1);
  }
  const out = path.join(root, "out");
  const written = await stopsWithWrittenOnDisk(out,
    archive.extractAll(out, { volumes: arriving(), signal: controller.signal }),
    (error) => error.name === "AbortError");
  assert.ok(written.length > 0 && written.length < 6, `${written.length} written`);
});

await inScratch("checksum", async (root) => {
  const writer = new RarWriter({ version: "rar50", level: 0 });
  const members = [0, 1, 2, 3].map((index) => member(index, 20_000));
  for (const [index, data] of members.entries()) writer.add(`m${index}.bin`, data);
  const bytes = await writer.bytes();
  const at = Buffer.from(bytes).indexOf(Buffer.from(members[2].subarray(0, 64)));
  bytes[at + 1000] ^= 0xff;
  const archive = await RarArchive.open(bytes);
  const written = await stopsWithWrittenOnDisk(root, archive.extractAll(root),
    (error) => error.code === "CHECKSUM_MISMATCH");
  assert.deepEqual(written.map((file) => path.basename(file)), ["m0.bin", "m1.bin"]);
});

await inScratch("progress", async (root) => {
  const writer = new RarWriter({ version: "rar50", level: 0 });
  for (let index = 0; index < 6; index++) writer.add(`m${index}.bin`, member(index, 3 << 20));
  const archive = await RarArchive.open(await writer.bytes());
  class Stop extends Error {}
  const onProgress = (event) => {
    if (event.completed > 0) throw new Stop("enough");
  };
  await stopsWithWrittenOnDisk(root, archive.extractAll(root, { onProgress }),
    (error) => error instanceof Stop);
  // The worker is still usable after stopping.
  assert.equal((await archive.extractAll(path.join(root, "again"))).length, 6);
});
