import assert from "node:assert/strict";
import { mkdir, mkdtemp, readdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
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

async function extractsEach(archive, solid) {
  assert.deepEqual(archive.entries.map((entry) => entry.name), ["same.txt", "big.bin", "same.txt"]);
  // A solid archive has what comes before the second decoded for it, which counts too.
  for (const [index, data, total] of [[0, "first", 5], [2, "second", solid ? 5011 : 6]]) {
    for (const overwrite of [false, true]) {
      const out = fresh();
      const events = [];
      const onProgress = (event) => events.push(event);
      const file = await archive.entries[index].extract(out, { overwrite, onProgress });
      assert.equal(file, path.join(out, "same.txt"));
      assert.equal(await readFile(file, "utf8"), data);
      assert.deepEqual(await readdir(out), ["same.txt"]);
      const totals = new Set(events.map((event) => event.total).filter((total) => total > 0));
      assert.deepEqual([...totals], [total]);
    }
  }
  const out = fresh();
  assert.deepEqual(await archive.extractAll(out, { members: [archive.entries[2], "big.bin"] }),
    ["big.bin", "same.txt"].map((name) => path.join(out, name)));
  assert.equal(await readFile(path.join(out, "same.txt"), "utf8"), "second");
}

try {
  for (const settings of [{ level: 0 }, { level: 3, solid: true }, { level: 0, volumeSize: 2000 }]) {
    for (const salvage of [false, true]) {
      await check(`one of two entries with a name extracts alone: ${JSON.stringify({ ...settings, salvage })}`, async () => {
        await extractsEach(await RarArchive.open(await repeated(settings), { salvage }), settings.solid);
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

  await check("only the members chosen are reported, and gone past", async () => {
    for (const settings of [{}, { volumeSize: 2000 }]) {
      const archive = await RarArchive.open(await failing(settings, true));
      for (const members of [[0, 2, 3], [0, 3]]) {
        const failed = [];
        const written = await archive.extractAll(fresh(), {
          members: members.map((index) => archive.entries[index]),
          onMemberError: (error) => failed.push([error.member, error.code]),
        });
        assert.deepEqual(written.map((file) => path.basename(file)), ["same.txt", "last.txt"]);
        assert.deepEqual(failed, members.includes(2) ? [["same.txt", "CHECKSUM_MISMATCH"]] : []);
      }
    }
  });

  await check("a link nobody chose is not read", async () => {
    const writer = new RarWriter({ version: "rar29", level: 0 }).addSymlink("link", "the target").add("a.txt", "a");
    const data = await writer.bytes();
    data[Buffer.from(data).indexOf("the target")] ^= 1;
    const archive = await RarArchive.open(data);
    await assert.rejects(archive.extractAll(fresh()), (error) => error.code === "CHECKSUM_MISMATCH");
    const written = await archive.extractAll(fresh(), { members: ["a.txt"] });
    assert.deepEqual(written.map((file) => path.basename(file)), ["a.txt"]);
  });

  await check("a member the worker can't write is the one reported", async () => {
    const extracted = async (data, prepare) => {
      const out = fresh();
      await mkdir(out);
      await prepare?.(out);
      const failed = [];
      const onMemberError = (error) => failed.push([error.member, error.code]);
      const written = await (await RarArchive.open(data)).extractAll(out, { onMemberError });
      return [written.map((file) => path.relative(out, file)), failed];
    };
    const linked = await new RarWriter({ version: "rar50", level: 0 })
      .add("a.txt", "damaged").addSymlink("link", "a.txt").add("z.txt", "last").bytes();
    const broken = redirect(linked, "link", HARD_LINK);
    broken[Buffer.from(broken).indexOf("damaged")] ^= 1;
    assert.deepEqual(await extracted(broken),
      [["z.txt"], [["a.txt", "CHECKSUM_MISMATCH"], ["link", "INVALID_ARCHIVE"]]]);

    const twice = await new RarWriter({ level: 0 }).add("same.txt", "1").add("qqqq.txt", "2").add("z.txt", "3").bytes();
    assert.deepEqual(await extracted(renamed(twice, "qqqq.txt", "same.txt")),
      [["same.txt", "z.txt"], [["same.txt", "INVALID_ARCHIVE"]]]);

    const climbing = await new RarWriter({ level: 0 }).add("qq", "1").add("z.txt", "2").bytes();
    assert.deepEqual(await extracted(renamed(climbing, "qq", "..")), [["z.txt"], [["..", "UNSAFE_ENTRY_NAME"]]]);

    const long = `${"n".repeat(300)}.txt`;
    const lengthy = await new RarWriter({ level: 0 }).add("a.txt", "1").add(long, "2").add("z.txt", "3").bytes();
    assert.deepEqual(await extracted(lengthy), [["a.txt", "z.txt"], [[long, "IO"]]]);

    const through = await new RarWriter({ level: 0 }).add("d/a.txt", "1").add("z.txt", "2").bytes();
    if (process.platform !== "win32") {
      assert.deepEqual(await extracted(through, (out) => symlink(temporary, path.join(out, "d"))),
        [["z.txt"], [["d/a.txt", "UNSAFE_ENTRY_NAME"]]]);
    }

    // The disk's own refusal still ends the call, before anything after it, and blames no member.
    const out = fresh();
    await mkdir(path.join(out, "d"), { recursive: true });
    await writeFile(path.join(out, "d", "a.txt"), "already there");
    const failed = [];
    await assert.rejects((await RarArchive.open(through)).extractAll(out, { onMemberError: (error) => failed.push(error) }),
      (error) => error.code === "IO" && error.details.systemCode === "EEXIST" && error.written.length === 0);
    assert.deepEqual(failed, []);
  });

  await check("a member refused for its name still gives a solid archive its history", async () => {
    const noise = Uint8Array.from({ length: 4000 }, (_, index) => (index * index * 7919) >> 5);
    const writer = new RarWriter({ version: "rar50", solid: true }).add("qq", noise).add("z.txt", noise);
    const data = renamed(await writer.bytes(), "qq", "..");
    const entries = (await RarArchive.open(data)).entries;
    assert.ok(entries[1].compressedSize * 2 < entries[0].compressedSize, "z.txt repeats the one refused");
    const damaged = Uint8Array.from(data);
    damaged[Buffer.from(data).indexOf("..") + 500] ^= 1;
    for (const [bytes, kept, also] of [[data, ["z.txt"], []], [damaged, [], ["z.txt"]]]) {
      const failed = [];
      const archive = await RarArchive.open(bytes);
      const written = await archive.extractAll(fresh(), { onMemberError: (error) => failed.push([error.member, error.code]) });
      assert.deepEqual(written.map((file) => path.basename(file)), kept);
      assert.deepEqual(failed[0], ["..", "UNSAFE_ENTRY_NAME"]);
      assert.deepEqual(failed.slice(1).map(([member]) => member), also);
      await assert.rejects(archive.extractAll(fresh()), (error) => error.code === "UNSAFE_ENTRY_NAME");
    }
  });

  await check("progress ends where the engine got to", async () => {
    for (const solid of [false, true]) {
      const writer = new RarWriter({ version: "rar50", solid });
      for (const name of ["a", "b", "c"]) writer.add(name, new Uint8Array(1000).fill(name.charCodeAt(0)));
      const archive = await RarArchive.open(await writer.bytes());
      const members = [archive.entries[2]];
      for (const [run, total] of [
        [(options) => members[0].bytes(options), solid ? 3000 : 1000],
        [(options) => archive.readMany(members, options), solid ? 3000 : 1000],
        [(options) => archive.extractAll(fresh(), { ...options, members }), solid ? 3000 : 1000],
        [(options) => archive.test(options), 3000],
      ]) {
        const counts = [];
        let last;
        await run({ onProgress: (event) => { last = event; counts.push(event.completed); } });
        assert.deepEqual(counts, [...counts].sort((left, right) => left - right), `solid=${solid}`);
        assert.deepEqual([last.completed, last.total], [total, total], `solid=${solid}`);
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
