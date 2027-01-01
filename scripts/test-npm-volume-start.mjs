// Which volumes `start` reads, through the built Node package.
import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, unlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { crc32 } from "./npm-test-headers.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const { RarArchive, RarWriter, RarError } = await import(
  pathToFileURL(path.join(here, "..", "npm", "node", "index.js")));

let passed = 0;
async function check(name, body) {
  await body();
  passed += 1;
  console.log(`  ok  ${name}`);
}

const FORMATS = ["rar15", "rar20", "rar29", "rar50"];
const filled = (length, seed) => Uint8Array.from({ length }, (_, index) => (index * 31 + (index >> 8) * seed) & 0xff);
// a.bin goes on into the second volume, and b.bin starts there.
const MEMBERS = { "a.bin": filled(5000, 3), "b.bin": filled(9000, 5), "c.txt": filled(700, 7), "d.bin": filled(5000, 11) };
const AFTER = ["b.bin", "c.txt", "d.bin"];

const coded = (code, pattern = /./) =>
  (error) => error instanceof RarError && error.code === code && pattern.test(error.message);
const names = (archive) => archive.entries.map((entry) => entry.name);
const cut = (archive) => archive.incompleteMembers.map((member) => [member.name, member.volumeIndex, member.missing]);
const temporary = await mkdtemp(path.join(os.tmpdir(), "rars-start-"));
let directories = 0;
const fresh = () => path.join(temporary, `out-${directories++}`);

async function writeSet(members, options) {
  const directory = fresh();
  await mkdir(directory);
  const writer = new RarWriter({ level: 0, volumeSize: 4096, ...options });
  for (const [name, data] of Object.entries(members)) writer.add(name, data);
  const paths = await writer.writeTo(path.join(directory, "set.rar"));
  return { paths, volumes: await Promise.all(paths.map(async (file) => new Uint8Array(await readFile(file)))) };
}

// RAR 3.00 marks every volume as the first, and numbers none.
function rar300Volume(members, goesOn, solid = false) {
  const block = (type, flags, fields) => {
    const body = Buffer.concat([Buffer.from([type, flags & 0xff, flags >> 8, fields.length + 7, 0]), fields]);
    const checksum = crc32(body);
    return Buffer.concat([Buffer.from([checksum & 0xff, (checksum >> 8) & 0xff]), body]);
  };
  const parts = [Buffer.from("Rar!\x1a\x07\x00", "latin1"), block(0x73, 0x0111 | Number(solid) << 3, Buffer.alloc(6))];
  for (const [name, data] of members) {
    const fields = Buffer.alloc(25 + name.length);
    fields.writeUInt32LE(data.length, 0);
    fields.writeUInt32LE(data.length, 4);
    fields[8] = 2;
    fields.writeUInt32LE(crc32(data), 9);
    fields.writeUInt32LE(0x5a213c4d, 13);
    fields[17] = 29;
    fields[18] = 0x30;
    fields.writeUInt16LE(name.length, 19);
    fields[21] = 0x20;
    fields.write(name, 25);
    parts.push(block(0x74, 0x8000, fields), data);
  }
  parts.push(block(0x7b, 0x4000 | Number(goesOn), Buffer.alloc(0)));
  return Buffer.concat(parts);
}

async function readsAfter(archive, label) {
  assert.deepEqual(names(archive), AFTER, label);
  assert.deepEqual(cut(archive), [["a.bin", 0, "start"]], label);
  for (const entry of archive.entries) assert.deepEqual(await entry.bytes(), MEMBERS[entry.name], label);
  assert.deepEqual(await archive.readMany(AFTER), AFTER.map((name) => MEMBERS[name]), label);
  await archive.test();
  await extracts((directory) => archive.extractAll(directory), label);
}

async function extracts(extract, label) {
  const written = await extract(fresh());
  assert.deepEqual(written.map((file) => path.basename(file)), AFTER, label);
  for (const file of written) {
    assert.deepEqual(new Uint8Array(await readFile(file)), MEMBERS[path.basename(file)], label);
  }
}

try {
  for (const version of FORMATS) {
    const { paths, volumes } = await writeSet(MEMBERS, { version });

    await check(`"here" reads from the volume given on: ${version}`, async () => {
      for (const earlier of ["there", "gone"]) {
        if (earlier === "gone") await unlink(paths[0]);
        const found = await RarArchive.open(paths[1], { start: "here" });
        assert.deepEqual(found.volumePaths, paths.slice(1));
        await readsAfter(found, `${earlier}, found`);
        await readsAfter(await RarArchive.open(volumes.slice(1), { start: "here" }), `${earlier}, given`);
        const first = await RarArchive.open(volumes[1], { start: "here" });
        assert.deepEqual(names(first), ["b.bin"]);
        await first.test({ volumes: volumes.slice(2) });
        await extracts((directory) => first.extractAll(directory, { volumes: volumes.slice(2) }), `${earlier}, arriving`);
        await assert.rejects(first.entries[0].bytes(), coded("MISSING_VOLUME"));
      }
    });

    await check(`"only_this" reads no other volume: ${version}`, async () => {
      for (const source of [paths[1], volumes[1]]) {
        const archive = await RarArchive.open(source, { start: "only_this" });
        assert.deepEqual(names(archive), ["a.bin", "b.bin"]);
        assert.deepEqual(archive.incompleteMembers, []);
        await assert.rejects(archive.entries[0].bytes(), (error) => coded("MISSING_VOLUME")(error)
          && error.details.volumeIndex === undefined);
        await assert.rejects(archive.entries[1].bytes(), (error) => coded("MISSING_VOLUME")(error)
          && error.details.volumeIndex === 1);
        await assert.rejects(archive.readMany(["a.bin"]), coded("MISSING_VOLUME"));
        await assert.rejects(archive.test(), coded("MISSING_VOLUME"));
        await assert.rejects(archive.extractAll(fresh()), coded("MISSING_VOLUME"));
        for (const call of [() => archive.test({ volumes: [] }), () => archive.extractAll(fresh(), { volumes: [] })]) {
          await assert.rejects(call(), coded("INVALID_OPTION", /only_this/));
        }
      }
      await assert.rejects(RarArchive.open(volumes, { start: "only_this" }), coded("INVALID_OPTION", /only_this/));
    });
  }

  await check('"here" leaves out a member that spans whole volumes', async () => {
    const tail = new TextEncoder().encode("tail");
    const { paths, volumes } = await writeSet({ "large.bin": filled(14_000, 3), "tail.txt": tail }, {});
    const archive = await RarArchive.open(paths[1], { start: "here" });
    assert.deepEqual(names(archive), ["tail.txt"]);
    assert.deepEqual(cut(archive), [["large.bin", 0, "start"]]);
    assert.deepEqual(await archive.entries[0].bytes(), tail);
    await archive.test();
    const rewritten = await RarWriter.fromArchive(archive, { preserve: false });
    assert.deepEqual(names(await RarArchive.open(await rewritten.bytes())), ["tail.txt"]);

    const first = await RarArchive.open(volumes[1], { start: "here", legacyNameEncoding: "detect" });
    assert.deepEqual(names(first), []);
    assert.deepEqual(cut(first), [["large.bin", 0, "both"]]);
    for (const options of [{}, { legacyNameEncoding: "detect" }]) {
      await first.test({ ...options, volumes: volumes.slice(2) });
      const written = await first.extractAll(fresh(), { ...options, volumes: volumes.slice(2) });
      assert.deepEqual(written.map((file) => path.basename(file)), ["tail.txt"]);
    }
    const whole = await RarArchive.open(paths[0], { start: "here" });
    assert.deepEqual(names(whole), ["large.bin", "tail.txt"]);
    assert.deepEqual(whole.incompleteMembers, []);
  });

  await check('"here" needs the volumes the member left out goes on into', async () => {
    for (const version of FORMATS) {
      const members = { "large.bin": filled(14_000, 3), "tail.txt": filled(6000, 5) };
      const { paths, volumes } = await writeSet(members, { version });
      for (const path of paths.slice(3)) await unlink(path);
      const missing = (error) => coded("MISSING_VOLUME")(error) && error.details.volumeIndex === 2;
      const found = await RarArchive.open(paths[1], { start: "here" });
      const given = await RarArchive.open(volumes.slice(1, 3), { start: "here" });
      for (const archive of [found, given]) {
        assert.deepEqual(names(archive), [], version);
        assert.deepEqual(cut(archive), [["large.bin", 0, "both"]], version);
        for (const options of [{}, { onProgress() {} }, { onMemberError() {} }]) {
          await assert.rejects(archive.test(options), missing, version);
          await assert.rejects(archive.extractAll(fresh(), options), missing, version);
        }
        await assert.rejects(RarWriter.fromArchive(archive, { preserve: false }), missing, version);
      }
      const first = await RarArchive.open(volumes[1], { start: "here" });
      for (const options of [{}, { legacyNameEncoding: "detect" }]) {
        const feed = () => ({ ...options, volumes: volumes.slice(2, 3) });
        await assert.rejects(first.test(feed()), coded("MISSING_VOLUME"), version);
        await assert.rejects(first.extractAll(fresh(), feed()), coded("MISSING_VOLUME"), version);
      }
    }
  });

  for (const version of FORMATS) {
    await check(`a set whose start is lost reads on from the volume given: ${version}`, async () => {
      const { paths, volumes } = await writeSet(MEMBERS, { version });
      await unlink(paths[0]);
      const found = await RarArchive.open(paths[1]);
      assert.deepEqual(found.volumePaths, paths.slice(1));
      for (const archive of [found, await RarArchive.open(volumes.slice(1))]) {
        assert.deepEqual(names(archive), Object.keys(MEMBERS));
        assert.deepEqual(archive.incompleteMembers, []);
        for (const name of AFTER) assert.deepEqual(await archive.get(name).bytes(), MEMBERS[name]);
        await assert.rejects(archive.get("a.bin").bytes(), coded("MISSING_VOLUME"));
        await assert.rejects(archive.test(), coded("MISSING_VOLUME"));
        const failed = [];
        const onMemberError = (error) => failed.push([error.member, error.code]);
        await archive.test({ onMemberError });
        await extracts((directory) => archive.extractAll(directory, { onMemberError }), version);
        assert.deepEqual(failed, Array(2).fill(["a.bin", "MISSING_VOLUME"]));
      }
    });
  }

  await check("a set with a later volume missing lists the members there are", async () => {
    // The second volume holds the end of a.bin, both text files, and the start of d.bin.
    const members = {
      "a.bin": filled(5000, 3), "b.txt": filled(300, 5), "c.txt": filled(301, 7), "d.bin": filled(9000, 11), "e.txt": filled(302, 13),
    };
    for (const version of FORMATS) {
      const { paths, volumes } = await writeSet(members, { version });
      const whole = await RarArchive.open(paths[0]);
      assert.equal(whole.missingVolume, undefined, version);
      assert.ok(whole.entries.every((entry) => !entry.isSplitAfter), version);
      for (const file of paths.slice(2)) await unlink(file);
      for (const [start, listed, leftOut, at] of [["set", ["a.bin", "b.txt", "c.txt", "d.bin"], [], 2],
        ["here", ["b.txt", "c.txt", "d.bin"], [["a.bin", 0, "start"]], 1]]) {
        const label = `${version} ${start}`;
        const missing = (error) => coded("MISSING_VOLUME")(error) && error.details.volumeIndex === at
          && error.details.path === paths[2];
        const archive = await RarArchive.open(paths[1], { start });
        assert.deepEqual(names(archive), listed, label);
        assert.deepEqual(archive.entries.filter((entry) => entry.isSplitAfter), [archive.get("d.bin")], label);
        assert.equal(archive.missingVolume, at, label);
        assert.deepEqual(cut(archive), leftOut, label);
        assert.equal(archive.get("e.txt"), undefined);
        assert.equal(archive.has("e.txt"), false);
        assert.deepEqual(archive.getAll("e.txt"), []);

        const entry = archive.get("b.txt");
        assert.deepEqual(await archive.readMany(["c.txt", entry]), [members["c.txt"], members["b.txt"]], label);
        const written = await archive.extractAll(fresh(), { members: ["c.txt", entry] });
        assert.deepEqual(written.map((file) => path.basename(file)), ["b.txt", "c.txt"], label);
        for (const call of [() => archive.get("d.bin").bytes(), () => archive.test(), () => archive.extractAll(fresh())]) {
          await assert.rejects(call, missing, label);
        }
        const first = start === "set" ? 0 : 1;
        const all = await archive.extractAll(fresh(), { volumes: volumes.slice(first + 1) });
        assert.deepEqual(all.map((file) => path.basename(file)), Object.keys(members).slice(first), label);
      }
      assert.equal((await RarArchive.open(paths[0], { start: "only_this" })).missingVolume, undefined, version);
      assert.equal((await RarArchive.open(volumes[0])).missingVolume, 1, version);
    }
  });

  await check("reading from a set reports its bytes as they decode", async () => {
    const members = { "a.bin": filled(3 << 20, 3), "b.bin": filled(2 << 20, 5) };
    const { volumes } = await writeSet(members, { volumeSize: 1 << 20 });
    const archive = await RarArchive.open(volumes);
    for (const [read, total] of [[(options) => archive.readMany(["b.bin", "a.bin"], options), 5 << 20],
      [(options) => archive.get("b.bin").bytes(options), 2 << 20]]) {
      const events = [];
      await read({ onProgress: (event) => events.push(event) });
      const counted = events.filter((event) => event.total === total).map((event) => event.completed);
      assert.ok(counted.some((completed) => completed > 0 && completed < total), String(counted));
      assert.equal(counted.at(-1), total);
    }
  });

  await check("a volume after the last is another set's", async () => {
    for (const version of ["rar29", "rar50"]) {
      const { paths } = await writeSet(MEMBERS, { version });
      const older = await writeSet({ "old.bin": filled(40_000, 13) }, { version });
      const place = (index) => path.join(path.dirname(paths[0]), path.basename(older.paths[index]));
      for (let index = paths.length; index < older.paths.length; index++) {
        await writeFile(place(index), older.volumes[index]);
      }
      const archive = await RarArchive.open(paths[0]);
      assert.deepEqual(archive.volumePaths, paths, version);
      assert.deepEqual(names(archive), Object.keys(MEMBERS), version);
      await archive.test();
    }
  });

  await check("a set that ends between members still misses its next volume", async () => {
    for (let size = 3900; ; size++) {
      assert.ok(size < 4096, "no size ends the volumes with a member");
      const { volumes } = await writeSet({ a: filled(size, 3), b: filled(size - 1, 5), c: filled(5000, 7) }, {});
      const ends = await Promise.all(volumes.slice(0, 2).map((volume) => RarArchive.open(volume, { start: "only_this" })));
      if (!ends.every((volume) => volume.entries.length === 1 && !volume.entries[0].isSplitAfter
          && !volume.entries[0].isSplitBefore)) continue;
      const archive = await RarArchive.open(volumes.slice(0, 2));
      const missing = (error) => coded("MISSING_VOLUME")(error) && error.details.volumeIndex === 2;
      await assert.rejects(archive.test(), missing);
      await assert.rejects(archive.extractAll(fresh()), missing);

      // Each by itself has all of its member.
      for (const [index, name] of ["a", "b"].entries()) {
        const alone = ends[index];
        await alone.test();
        await alone.test({ onProgress() {} });
        const [file] = await alone.extractAll(fresh());
        assert.deepEqual(new Uint8Array(await readFile(file)), filled(size - index, index ? 5 : 3), name);
        await assert.rejects(RarWriter.fromArchive(alone, { preserve: false }), coded("INVALID_OPTION", /only_this/));
      }
      break;
    }
  });

  await check("a volume that says it is the first is placed by its name", async () => {
    const members = Array.from({ length: 6 }, (_, index) => [`m${index}`, filled(300 + index, index)]);
    const directory = fresh();
    await mkdir(directory);
    const paths = [1, 2, 3].map((number) => path.join(directory, `set.part${number}.rar`));
    for (const [index, file] of paths.entries()) {
      await writeFile(file, rar300Volume(members.slice(index * 2, index * 2 + 2), index < 2));
    }
    for (const [index, file] of paths.entries()) {
      const whole = await RarArchive.open(file);
      assert.deepEqual(whole.volumePaths, paths);
      assert.deepEqual(names(whole), members.map(([name]) => name));
      await whole.test();
      const later = await RarArchive.open(file, { start: "here" });
      assert.deepEqual(later.volumePaths, paths.slice(index));
      assert.deepEqual(names(later), members.slice(index * 2).map(([name]) => name));
      await later.test();
    }
  });

  await check("a solid volume that says it is the first is refused by its name", async () => {
    const members = Array.from({ length: 4 }, (_, index) => [`m${index}`, filled(300 + index, index)]);
    const directory = fresh();
    await mkdir(directory);
    const paths = [1, 2].map((number) => path.join(directory, `set.part${number}.rar`));
    for (const [index, file] of paths.entries()) {
      await writeFile(file, rar300Volume(members.slice(index * 2, index * 2 + 2), index < 1, true));
    }
    await (await RarArchive.open(paths[1])).test();
    for (const start of ["here", "only_this"]) {
      const archive = await RarArchive.open(paths[1], { start });
      const failed = [];
      const refused = coded("MISSING_VOLUME", /solid/);
      await assert.rejects(archive.test({ onMemberError: (error) => failed.push(error) }), refused, start);
      await assert.rejects(archive.entries[0].bytes(), refused, start);
      assert.deepEqual(failed, [], start);
    }
  });

  await check("a part number in an old-style name isn't the volume's", async () => {
    for (const version of ["rar15", "rar20", "rar29"]) {
      const directory = fresh();
      await mkdir(directory);
      const writer = new RarWriter({ version, level: 0, volumeSize: 4096 });
      for (const [name, data] of Object.entries(MEMBERS)) writer.add(name, data);
      const paths = await writer.writeTo(path.join(directory, "movie.part2.rar"));
      assert.equal(path.basename(paths[1]), "movie.part2.r00");
      for (const file of paths) {
        const archive = await RarArchive.open(file);
        assert.deepEqual(archive.volumePaths, paths, version);
        await archive.test();
      }
    }
  });

  await check("a volume that starts inside a member says it is a later one", async () => {
    const fixture = path.join(here, "..", "crates/rars/tests/fixtures/rar15_40/rar300/multivol_oldnaming_rar300.r00");
    for (const options of [{ start: "here" }, { start: "only_this" }, { start: "here", salvage: true }]) {
      const archive = await RarArchive.open(fixture, options);
      assert.equal(archive.isFirstVolume, false, JSON.stringify(options));
      assert.equal(archive.volumeIndex, undefined, JSON.stringify(options));
    }
    const whole = await RarArchive.open(fixture, { salvage: true });
    assert.equal(whole.volumePaths.length, 2);
    assert.equal(whole.isFirstVolume, true);
  });

  await check("a solid set can't be decoded without its start", async () => {
    const { paths } = await writeSet(MEMBERS, { version: "rar50", solid: true });
    for (const start of ["here", "only_this"]) {
      const archive = await RarArchive.open(paths[1], { start });
      const entry = archive.entries.at(-1);
      const refused = coded("MISSING_VOLUME", /solid/);
      await assert.rejects(entry.bytes(), refused, start);
      await assert.rejects(archive.readMany([entry]), refused, start);
      await assert.rejects(archive.test(), refused, start);
      await assert.rejects(archive.extractAll(fresh()), refused, start);
      await assert.rejects(RarWriter.fromArchive(archive, { preserve: false }),
        start === "here" ? refused : coded("INVALID_OPTION"), start);
    }
  });

  await check("start is checked before any work", async () => {
    for (const start of ["first", "onlyThis", "", true, 1]) {
      await assert.rejects(RarArchive.open("nowhere.rar", { start }), coded("INVALID_OPTION", /only_this/));
    }
    await assert.rejects(RarArchive.open("nowhere.rar", { firstVolumeOnly: true }),
      (error) => error instanceof TypeError && /now called start/.test(error.message));
  });
} finally {
  await rm(temporary, { recursive: true, force: true });
}

console.log(`${passed} volume start checks passed`);
