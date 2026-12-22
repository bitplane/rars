import assert from "node:assert/strict";
import { mkdtemp, readdir, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { HARD_LINK, redirect, renamed } from "./npm-test-headers.mjs";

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
  // same.txt again after big.bin, or straight after itself, with a byte of it flipped.
  async function failing(settings, between) {
    const writer = new RarWriter({ version: "rar50", level: 0, ...settings }).add("same.txt", "first");
    if (between) writer.add("big.bin", new Uint8Array(5000).fill(7));
    writer.add("qqqq.txt", "damaged").add("last.txt", "last");
    const parts = settings.volumeSize === undefined ? [await writer.bytes()] : await writer.volumes();
    let changed = 0;
    const broken = parts.map((part) => {
      const at = Buffer.from(part).indexOf("damaged");
      if (at < 0) return part;
      changed += 1;
      const data = renamed(part, "qqqq.txt", "same.txt");
      data[at] ^= 1;
      return data;
    });
    assert.equal(changed, 1);
    return settings.volumeSize === undefined ? broken[0] : broken;
  }

  await check("a failed entry never takes an earlier one of its name with it", async () => {
    for (const settings of [{}, { volumeSize: 2000 }]) {
      for (const between of [false, true]) {
        for (const overwrite of [true, "rename"]) {
          const label = JSON.stringify({ settings, between, overwrite });
          const data = await failing(settings, between);
          for (const salvage of [false, true]) {
            const archive = await RarArchive.open(data, { salvage });
            const out = fresh();
            const failed = [];
            const written = await archive.extractAll(out, { overwrite, onMemberError: (error) => failed.push(error.member) });
            assert.deepEqual(failed, ["same.txt"], label);
            const kept = ["same.txt", ...(between ? ["big.bin"] : []), "last.txt"];
            assert.deepEqual(written.map((file) => path.basename(file)), kept, label);
            assert.deepEqual((await readdir(out)).sort(), [...kept].sort(), label);
            assert.equal(await readFile(path.join(out, "same.txt"), "utf8"), "first", label);
          }
          const strict = fresh();
          await assert.rejects((await RarArchive.open(data)).extractAll(strict, { overwrite }),
            (error) => error.code === "CHECKSUM_MISMATCH", label);
          assert.equal(await readFile(path.join(strict, "same.txt"), "utf8"), "first", label);
        }
      }
    }
  });

  await check("a hard link to its own name in another case keeps the file", async () => {
    const writer = new RarWriter({ version: "rar50", level: 0 }).add("A", "data").addSymlink("a", "A");
    const out = fresh();
    await (await RarArchive.open(redirect(await writer.bytes(), "a", HARD_LINK))).extractAll(out, { overwrite: true });
    // One file on a disk that ignores case, two links elsewhere.
    assert.equal(await readFile(path.join(out, "A"), "utf8"), "data");
    assert.equal(await readFile(path.join(out, "a"), "utf8"), "data");
  });

  await check("a read empties only the entry that failed, not another of its name", async () => {
    const archive = await RarArchive.open(await failing({}, true));
    const failed = [];
    const read = await archive.readMany(archive.entries, { onMemberError: (error) => failed.push(error.member) });
    assert.deepEqual(read.map((data) => data.length), [5, 5000, 0, 4]);
    assert.deepEqual(failed, ["same.txt"]);
  });
} finally {
  await rm(temporary, { recursive: true, force: true });
}

console.log(`${passed} member selection checks passed`);
