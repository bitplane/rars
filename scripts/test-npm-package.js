// Exercise the packed-shape async JavaScript API under Node.
import "./test-wasm-bindings.cjs";
import "./test-npm-api.mjs";
import "./test-npm-errors.mjs";
import "./test-npm-client.mjs";
import "./test-npm-browser.mjs";
import "./test-npm-node.mjs";
import "./test-npm-local-times.mjs";
import "./test-npm-salvage.mjs";
import "./test-npm-volume-start.mjs";
import "./test-npm-extract-modes.mjs";
import "./test-npm-extract-behaviour.mjs";
import "./test-npm-extract-stopped.mjs";
import "./test-npm-extract-members.mjs";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";
import { lstat, mkdir, mkdtemp, readdir, readFile, readlink, rm, stat, writeFile } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import assert from "node:assert/strict";
import { crc32, withSymlinkRecord } from "./npm-test-headers.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const commonjs = require(path.join(here, "..", "npm"));
const esm = await import(pathToFileURL(path.join(here, "..", "npm", "node", "index.js")));
const { RarArchive, RarWriter, RarError, repair, repairVolumes, isRarFile, isRarFileSfx, checkPassword, version, archiveVersions } = esm;

let passed = 0;
async function check(name, body) {
  await body();
  passed += 1;
  console.log(`  ok  ${name}`);
}

const text = new TextEncoder();
const decode = (bytes) => new TextDecoder().decode(bytes);
const HELLO = text.encode("hello from rars ".repeat(64));
const SECOND = text.encode("a second member");
// Volume sizes include headers, so split tests need a payload several times
// the size of one volume's headers.
const LARGE = text.encode("hello from rars ".repeat(512));

console.log(`rars ${version}`);

await check("CommonJS and ESM expose the same async API", async () => {
  assert.equal(typeof commonjs.RarArchive.open, "function");
  assert.equal(commonjs.version, version);
  assert.deepEqual(commonjs.archiveVersions, archiveVersions);
  assert.throws(() => new RarWriter({ format: "rar29" }), /now called version/);
  assert.throws(() => new RarWriter({ version: "RAR50" }), /unknown RAR version/);
  for (const settings of [
    { level: -1 }, { level: 6 }, { recoveryPercent: 0 }, { recoveryPercent: 101 },
    { version: "rar15", recoveryPercent: 5 },
    { version: "rar40", recoveryPercent: 5, volumeSize: 65536 }, { encryptHeaders: true },
    { version: "rar20", password: "pw", encryptHeaders: true }, { volumeSize: 0 },
    { comment: "note", volumeSize: 4096 },
  ]) {
    assert.throws(() => new RarWriter(settings),
      (error) => error instanceof RarError && error.code === "INVALID_OPTION", JSON.stringify(settings));
  }
  assert.throws(() => new RarWriter({ level: "3" }), TypeError);
});

await check("every format round-trips without blocking API calls", async () => {
  for (const format of archiveVersions) {
    const writer = new RarWriter({ version: format });
    writer.add("hello.txt", HELLO).add("dir/second.txt", SECOND);
    const input = HELLO.buffer;
    const bytes = await writer.bytes();
    assert.equal(input.byteLength, HELLO.byteLength, "input must not be detached");
    const archive = await RarArchive.open(bytes);
    assert.deepEqual(archive.entries.map((entry) => entry.name), ["hello.txt", "dir/second.txt"]);
    assert.deepEqual(await archive.get("hello.txt").bytes(), HELLO, format);
    assert.deepEqual(await archive.readMany([archive.entries[1], "hello.txt", archive.entries[1]]), [SECOND, HELLO, SECOND]);
    await archive.test();
    archive.close();
    writer.close();
  }
});

await check("metadata and immutable entry objects are friendly JavaScript", async () => {
  const writer = new RarWriter({ version: "rar50" });
  writer.add("hello.txt", HELLO, {
    mode: 0o100644,
    mtime: new Date("2025-02-03T04:05:06Z"),
  });
  const archive = await RarArchive.open(await writer.bytes());
  const [entry] = archive.entries;
  assert.equal(entry.name, "hello.txt");
  assert.equal(entry.atime, undefined);
  assert.equal(entry.birthtime, undefined);
  assert.equal(entry.size, HELLO.length);
  assert.equal(entry.isDirectory, false);
  assert.ok(entry.compressedSize > 0);
  assert.ok(Object.isFrozen(entry));
  assert.deepEqual(archive.get(entry.nameBytes), entry);
  assert.deepEqual(archive.getAll("hello.txt"), [entry]);
});

await check("modification times read back as written in every family", async () => {
  // An even second: RAR 1.5-4.x store DOS times in 2-second steps.
  const mtime = new Date("2025-02-03T04:05:06Z");
  for (const format of ["rar50", "rar29"]) {
    const writer = new RarWriter({ version: format });
    writer.add("hello.txt", HELLO, { mtime });
    writer.add("seconds.txt", HELLO, { mtime: mtime.valueOf() / 1000 });
    const archive = await RarArchive.open(await writer.bytes());
    assert.equal(archive.entries[0].mtime.valueOf(), mtime.valueOf(), format);
    assert.equal(archive.entries[1].mtime.valueOf(), mtime.valueOf(), format);
    archive.close();
    writer.close();
  }
});

await check("passwords, comments and structured errors work", async () => {
  const writer = new RarWriter({
    version: "rar50",
    password: "hunter2",
    encryptHeaders: true,
    comment: "written by rars",
  });
  writer.add("secret.txt", HELLO);
  const bytes = await writer.bytes();
  await assert.rejects(RarArchive.open(bytes), (error) =>
    error instanceof RarError && error.code === "PASSWORD_REQUIRED");
  const archive = await RarArchive.open(bytes, { password: "hunter2" });
  assert.equal(decode(archive.comment), "written by rars");
  assert.deepEqual(await archive.get("secret.txt").bytes(), HELLO);
});

// A RAR 4 archive with a plain member and an archive comment encrypted on its own, which
// the writer doesn't make: a member named CMT turned into the comment's service block.
async function withEncryptedComment(password, comment) {
  const blocks = (bytes) => {
    const view = new DataView(bytes.buffer, bytes.byteOffset);
    const found = [];
    for (let at = 7; at + 7 <= bytes.length;) {
      const size = view.getUint16(at + 5, true);
      const data = view.getUint16(at + 3, true) & 0x8000 ? view.getUint32(at + 7, true) : 0;
      found.push({ type: bytes[at + 2], at, size, end: at + size + data });
      at += size + data;
    }
    return found;
  };
  const secret = await new RarWriter({ version: "rar40", password }).add("CMT", comment).bytes();
  const file = blocks(secret).find((block) => block.type === 0x74);
  const view = new DataView(secret.buffer, secret.byteOffset);
  secret[file.at + 2] = 0x7a;
  view.setUint32(file.at + 28, 0, true);
  view.setUint16(file.at, crc32(secret.subarray(file.at + 2, file.at + file.size)) & 0xffff, true);
  const plain = await new RarWriter({ version: "rar40", level: 0 }).add("plain.txt", "public").bytes();
  const member = blocks(plain).find((block) => block.type === 0x74);
  return new Uint8Array(Buffer.concat([secret.subarray(0, file.end), plain.subarray(member.at)]));
}

await check("a comment that can't be read leaves the members readable", async () => {
  const encrypted = await withEncryptedComment("hunter2", "a secret note");
  const damaged = await new RarWriter({ version: "rar40", level: 0, comment: "a comment to damage ".repeat(8) })
    .add("plain.txt", "public").bytes();
  // The comment's block comes before the member's; this is inside its packed data.
  damaged[Buffer.from(damaged).indexOf("CMT") + 12] ^= 0xff;
  for (const [bytes, options, code] of [
    [encrypted, {}, "PASSWORD_REQUIRED"],
    [encrypted, { password: "wrong" }],
    [damaged, {}],
  ]) {
    for (const salvage of [false, true]) {
      const archive = await RarArchive.open(bytes, { ...options, salvage });
      assert.equal(archive.comment, undefined);
      assert.equal(decode(await archive.get("plain.txt").bytes()), "public");
      await assert.rejects(archive.readComment(), (error) => error instanceof RarError
        && error.code !== "INTERNAL" && (code === undefined || error.code === code));
    }
  }
  const archive = await RarArchive.open(encrypted);
  assert.equal(decode(await archive.readComment({ password: "hunter2" })), "a secret note");
  assert.equal(decode((await RarArchive.open(encrypted, { password: "hunter2" })).comment), "a secret note");
});

await check("rar29 writes a comment in an encrypted volume set", async () => {
  const big = new Uint8Array(20 * 1024).map((_, index) => (index * 7919) % 251);
  const parts = await new RarWriter({
    version: "rar29",
    level: 0,
    password: "hunter2",
    encryptHeaders: true,
    comment: "volume note",
    volumeSize: 4096,
  }).add("big.bin", big).volumes();
  assert.ok(parts.length > 1);
  const archive = await RarArchive.open(parts, { password: "hunter2" });
  assert.equal(decode(archive.comment), "volume note");
  assert.deepEqual(await archive.get("big.bin").bytes(), big);
});

await check("volume sets are logical archives", async () => {
  const payload = new Uint8Array(300000).fill(7);
  const writer = new RarWriter({ version: "rar50", level: 0, volumeSize: 64 * 1024 });
  writer.add("big.bin", payload);
  await assert.rejects(writer.bytes(), (error) => error.code === "INVALID_OPTION" && /volumes\(\)/.test(error.message));
  await assert.rejects(new RarWriter().add("a", "a").volumes(), (error) => error.code === "INVALID_OPTION");
  const volumes = await writer.volumes();
  assert.ok(volumes.length > 1);
  await assert.rejects((async () => {
    const partial = await RarArchive.open(volumes.slice(0, -1));
    await partial.entries[0].bytes();
  })(), (error) => error instanceof RarError && error.code === "MISSING_VOLUME");
  const archive = await RarArchive.open(volumes);
  assert.deepEqual(archive.entries.map((entry) => entry.name), ["big.bin"]);
  assert.equal(archive.entries[0].volumeIndex, 0);
  assert.equal(archive.isVolume, true);
  assert.equal(archive.volumeIndex, 0);
  assert.equal(archive.isFirstVolume, true);
  assert.equal(archive.volumeNaming, "part");
  const second = await RarArchive.open(volumes[1]);
  assert.equal(second.volumeIndex, 1);
  assert.equal(second.isFirstVolume, false);
  second.close();
  const plain = await RarArchive.open(await new RarWriter().add("a", "a").bytes());
  assert.deepEqual([plain.isVolume, plain.volumeIndex, plain.isFirstVolume], [false, 0, true]);
  plain.close();
  assert.ok(archive.has("big.bin"));
  assert.ok(!archive.has("missing"));
  assert.deepEqual(await archive.entries[0].bytes(), payload);
});

await check("repair restores damaged bytes", async () => {
  const payload = Uint8Array.from({ length: 200000 }, (_, index) => (index * 7 + (index >> 5)) & 0xff);
  const writer = new RarWriter({ version: "rar50", level: 0, recoveryPercent: 10 });
  writer.add("payload.bin", payload);
  const damaged = Uint8Array.from(await writer.bytes());
  for (let i = 0; i < 64; i += 1) damaged[Math.floor(damaged.length / 2) + i] ^= 0xff;
  const repaired = await repair(damaged);
  assert.equal(repaired.report.changed, true);
  assert.equal(repaired.report.dataRepaired, true);
  assert.ok(repaired.report.expectedRecoveryShards >= 1);
  const archive = await RarArchive.open(repaired.data);
  assert.deepEqual(await archive.entries[0].bytes(), payload);

  const directory = await mkdtemp(path.join(os.tmpdir(), "rars-repair-"));
  try {
    const output = path.join(directory, "fixed.rar");
    const written = await repair(damaged, { output });
    assert.equal(written.data, undefined);
    assert.equal(written.report.dataRepaired, true);
    assert.deepEqual(await (await RarArchive.open(output)).entries[0].bytes(), payload);
    await assert.rejects(repair(damaged, { output }),
      (error) => error.code === "IO" && error.details.systemCode === "EEXIST");
    assert.equal((await repair(damaged, { output, overwrite: true })).data, undefined);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

await check("repairVolumes rebuilds a missing volume of either format", async () => {
  const fixtures = path.join(here, "..", "crates", "rars", "tests", "fixtures");
  const directory = await mkdtemp(path.join(os.tmpdir(), "rars-repair-volumes-"));
  try {
    for (const [prefix, total, rev, state] of [
      ["rar50/multivol_rev", 5, "part1", "intact"],
      ["rar15_40/rar300/rev_newstyle", 4, "part1", "intact"],
      ["rar15_40/rar300/rev_oldstyle", 4, "part4_2_1", "unchecked"],
    ]) {
      const file = (part, extension) => path.join(fixtures, `${prefix}.${part}.${extension}`);
      const parts = Array.from({ length: total }, (_, index) => `part${index + 1}`);
      const volumes = await Promise.all(parts.map(async (part) => new Uint8Array(await readFile(file(part, "rar")))));
      const given = [file(rev, "rev"), ...parts.filter((part) => part !== "part2").map((part) => file(part, "rar"))];
      const states = parts.map((part) => part === "part2" ? "rebuilt" : state);
      const names = parts.map((part) => `${path.basename(prefix)}.${part}.rar`);

      const repaired = await repairVolumes(given);
      assert.deepEqual(repaired, {
        volumes: parts.map((_, index) => ({ name: names[index], state: states[index], data: volumes[index] })),
        damagedRecovery: [],
      });

      const output = path.join(directory, path.basename(prefix));
      const written = await repairVolumes(given, { output });
      assert.deepEqual(written.volumes.map((volume) => [volume.name, volume.state, volume.data]),
        names.map((name, index) => [name, states[index], undefined]));
      for (const [index, name] of names.entries()) {
        assert.deepEqual(new Uint8Array(await readFile(path.join(output, name))), volumes[index]);
      }
      // One existing volume refuses the set, and the rest are not written.
      for (const name of names.slice(0, -1)) await rm(path.join(output, name));
      await writeFile(path.join(output, names.at(-1)), "precious");
      await assert.rejects(repairVolumes(given, { output }),
        (error) => error.code === "IO" && error.details.systemCode === "EEXIST");
      assert.deepEqual(await readdir(output), [names.at(-1)]);
      assert.equal(await readFile(path.join(output, names.at(-1)), "utf8"), "precious");
      await repairVolumes(given, { output, overwrite: true });
      assert.deepEqual((await readdir(output)).sort(), names);
      assert.deepEqual(new Uint8Array(await readFile(path.join(output, names.at(-1)))), volumes.at(-1));

      // Bytes have no name, so a set needs content that says what each file is.
      const bytes = await Promise.all(given.map((name) => readFile(name)));
      if (state === "intact") {
        assert.deepEqual((await repairVolumes(bytes)).volumes.map((volume) => [volume.name, volume.data]),
          volumes.map((data, index) => [`repaired.part${index + 1}.rar`, data]));
      } else {
        await assert.rejects(repairVolumes(bytes), (error) => error.code === "INVALID_OPTION");
        const files = bytes.map((data, index) => new File([data], path.basename(given[index])));
        assert.deepEqual(await repairVolumes(files), repaired);
      }
      await assert.rejects(repairVolumes(given.slice(0, 2)), RarError);
      if (state !== "intact") continue;
      const flipped = Uint8Array.from(bytes[0]);
      flipped[flipped.length - 100] ^= 1;
      for (const damaged of [flipped, new Uint8Array(flipped.length)]) {
        const rev = new File([damaged], "damaged.rev");
        assert.deepEqual(await repairVolumes([given[0], rev, ...given.slice(1)]),
          { ...repaired, damagedRecovery: [1] });
        await assert.rejects(repairVolumes([given[0], rev, ...given.slice(2)]),
          (error) => error instanceof RarError && error.message.includes("damaged.rev"));
      }
    }
    // A set in mixed case, repaired in its own folder, is left under one set of names.
    const mixed = path.join(directory, "mixed");
    await mkdir(mixed);
    const own = [];
    for (const [from, to] of [["part1.rev", "SET.PART1.REV"], ["part1.rar", "SET.part1.rar"],
      ["part3.rar", "SET.PART3.RAR"], ["part4.rar", "SET.part4.rar"], ["part5.rar", "SET.PART5.RAR"]]) {
      own.push(path.join(mixed, to));
      await writeFile(own.at(-1), await readFile(path.join(fixtures, `rar50/multivol_rev.${from}`)));
    }
    await repairVolumes(own, { output: mixed, overwrite: true });
    assert.deepEqual((await readdir(mixed)).map((name) => name.toLowerCase()).sort(),
      ["set.part1.rar", "set.part1.rev", "set.part2.rar", "set.part3.rar", "set.part4.rar", "set.part5.rar"]);

    const bad = path.join(directory, "bad.rev");
    await writeFile(bad, "not a recovery volume");
    await assert.rejects(repairVolumes([bad]),
      (error) => error.code === "INVALID_ARCHIVE" && error.message.includes("bad.rev"));
    await assert.rejects(repairVolumes(bad), TypeError);
    await assert.rejects(repair([bad, bad]), /repairVolumes/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

await check("a set written over a longer one leaves none of its volumes", async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), "rars-leftovers-"));
  const refusal = (file) => (error) => error instanceof RarError && error.code === "IO"
    && error.message.includes(path.basename(file));
  const contents = (paths) => Promise.all(paths.map((file) => readFile(file)));
  try {
    for (const settings of [
      { version: "rar14" }, { version: "rar29" }, { version: "rar50" },
      { version: "rar29", password: "secret", encryptHeaders: true },
      { version: "rar50", password: "secret", encryptHeaders: true },
    ]) {
      const root = await mkdtemp(path.join(directory, "set-"));
      const first = path.join(root, "set.rar");
      const set = (length, options = settings) => new RarWriter({ ...options, level: 0, volumeSize: 1024 })
        .add("a.bin", new Uint8Array(length).fill(7));
      const long = await set(6000).writeTo(first);
      const short = await set(1500).writeTo(first, { overwrite: true });
      assert.ok(long.length > short.length && short.length > 1, JSON.stringify(settings));
      assert.deepEqual((await readdir(root)).sort(), short.map((file) => path.basename(file)).sort());
      const archive = await RarArchive.open(short[0], { password: settings.password });
      assert.deepEqual(archive.volumePaths, short);
      assert.equal((await archive.entries[0].bytes()).length, 1500);
      archive.close();

      // One that can't be tied to the old set refuses the new one.
      await set(6000).writeTo(first, { overwrite: true });
      await writeFile(long.at(-1), "notes");
      let before = await contents(long);
      await assert.rejects(set(1500).writeTo(first, { overwrite: true }), refusal(long.at(-1)));
      assert.deepEqual(await contents(long), before);
      if (settings.password === undefined) continue;
      await set(6000).writeTo(first, { overwrite: true });
      before = await contents(long);
      await assert.rejects(set(1500, { version: settings.version }).writeTo(first, { overwrite: true }), RarError);
      assert.deepEqual(await contents(long), before);
    }

    const fixtures = path.join(here, "..", "crates", "rars", "tests", "fixtures", "rar50");
    const name = (index) => `multivol_rev.part${index}.rar`;
    const given = [path.join(fixtures, "multivol_rev.part1.rev"),
      ...[1, 3, 4, 5].map((index) => path.join(fixtures, name(index)))];
    const output = await mkdtemp(path.join(directory, "repaired-"));
    const parts = await new RarWriter({ level: 0, volumeSize: 1024 }).add("a.bin", new Uint8Array(6000)).volumes();
    assert.ok(parts.length > 5 && parts.length < 10);
    for (const [index, part] of parts.entries()) await writeFile(path.join(output, name(index + 1)), part);
    await repairVolumes(given, { output, overwrite: true });
    assert.deepEqual((await readdir(output)).sort(), [1, 2, 3, 4, 5].map(name));
    await writeFile(path.join(output, name(6)), "notes");
    await assert.rejects(repairVolumes(given, { output, overwrite: true }), refusal(name(6)));
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

await check("checkPassword finds the right candidate and opens the archive", async () => {
  for (const encryptHeaders of [false, true]) {
    const bytes = await new RarWriter({ password: "right", encryptHeaders }).add("a.txt", HELLO).bytes();
    const found = await checkPassword(bytes, ["wrong", text.encode("also wrong"), "right", "later"]);
    assert.equal(found.correct, "right");
    assert.equal(found.needsPassword, true);
    assert.deepEqual(await found.archive.get("a.txt").bytes(), HELLO);
    const none = await checkPassword(bytes, ["wrong"]);
    assert.equal(none.correct, undefined);
    assert.equal(none.archive === undefined, encryptHeaders);
  }
  const plain = await checkPassword(await new RarWriter().add("a.txt", "a").bytes(), ["unused"]);
  assert.equal(plain.needsPassword, false);
  assert.equal(plain.correct, undefined);
  assert.deepEqual(plain.archive.entries.map((entry) => entry.name), ["a.txt"]);
  await assert.rejects(checkPassword(new Uint8Array(1), [1]), TypeError);
  for (const encryptHeaders of [false, true]) {
    const bytes = await new RarWriter({ level: 0, password: "right", encryptHeaders })
      .add("a.txt", "a".repeat(5000)).bytes();
    const cut = bytes.subarray(0, 1000);
    await assert.rejects(checkPassword(cut, ["wrong", "right"]), RarError);
    const found = await checkPassword(cut, ["wrong", "right"], { allowTruncated: true });
    assert.equal(found.correct, "right");
    assert.equal(found.archive, undefined);
  }
});

await check("RarWriter.fromArchive carries members over, and edits before writing", async () => {
  const source = await new RarWriter({ level: 3, comment: "set comment" })
    .add("keep.txt", HELLO, { mtime: new Date("2020-01-02T03:04:05Z"), comment: "member comment" })
    .add("drop.txt", "gone")
    .addDirectory("dir")
    .addSymlink("dir/link", "../keep.txt")
    .bytes();
  const archive = await RarArchive.open(source);
  const writer = await RarWriter.fromArchive(archive);
  assert.deepEqual(writer.names, ["keep.txt", "drop.txt", "dir", "dir/link"]);
  const bytes = await writer.remove("drop.txt").rename("keep.txt", "kept.txt").add("new.txt", "new").bytes();
  const result = await RarArchive.open(bytes);
  assert.deepEqual(result.entries.map((entry) => entry.name), ["kept.txt", "dir", "dir/link", "new.txt"]);
  assert.deepEqual(await result.get("kept.txt").bytes(), HELLO);
  assert.equal(result.get("kept.txt").mtime.toISOString(), "2020-01-02T03:04:05.000Z");
  assert.equal(new TextDecoder().decode(await result.readComment()), "set comment");
  assert.equal(new TextDecoder().decode(await result.get("kept.txt").readComment()), "member comment");
  assert.equal(new TextDecoder().decode(await result.get("dir/link").readLink()), "../keep.txt");
  // An encrypted source is written encrypted again with the same password.
  const secret = await new RarWriter({ password: "pw" }).add("s.txt", HELLO).bytes();
  const again = await (await RarWriter.fromArchive(await RarArchive.open(secret, { password: "pw" }))).bytes();
  await assert.rejects((await RarArchive.open(again)).get("s.txt").bytes());
  assert.deepEqual(await (await RarArchive.open(again, { password: "pw" })).get("s.txt").bytes(), HELLO);
  // A volume set is read whole, a member split across volumes included, and written as one archive.
  const big = new Uint8Array(200 * 1024).map((_, index) => (index * 7919) % 251);
  const parts = await new RarWriter({ level: 0, volumeSize: 64 * 1024 }).add("big.bin", big).add("small.txt", HELLO).volumes();
  assert.ok(parts.length > 2);
  const joined = await (await RarWriter.fromArchive(await RarArchive.open(parts), { preserve: false })).bytes();
  const whole = await RarArchive.open(joined);
  assert.deepEqual(whole.entries.map((entry) => entry.name), ["big.bin", "small.txt"]);
  assert.deepEqual(await whole.get("big.bin").bytes(), big);
  // Too small a staging limit refuses the write. Preserved, these members would keep
  // their packed data and stage nothing.
  const capped = await RarWriter.fromArchive(archive, { maxStagedBytes: 1, preserve: false });
  await assert.rejects(capped.bytes(), (error) => error.code === "RESOURCE_LIMIT");
});

await check("Node reads a volume set while its later parts arrive", async () => {
  const big = new Uint8Array(200 * 1024).map((_, index) => (index * 7919) % 251);
  const parts = await new RarWriter({ level: 0, volumeSize: 64 * 1024 })
    .add("big.bin", big).add("small.txt", HELLO).volumes();
  assert.ok(parts.length > 2);
  const directory = await mkdtemp(path.join(os.tmpdir(), "rars-arriving-"));
  try {
    const archive = await RarArchive.open(parts[0]);
    const pulled = [];
    async function* arriving() {
      for (let index = 1; index < parts.length; index++) {
        await new Promise((resolve) => setTimeout(resolve, 20));
        pulled.push(index);
        yield parts[index];
      }
    }
    const written = await archive.extractAll(path.join(directory, "out"), { volumes: arriving() });
    assert.deepEqual(pulled, parts.slice(1).map((_, index) => index + 1));
    assert.deepEqual(written.map((file) => path.basename(file)).sort(), ["big.bin", "small.txt"]);
    assert.deepEqual(new Uint8Array(await readFile(path.join(directory, "out", "big.bin"))), big);
    // Paths work too, from a plain iterable.
    const files = [];
    for (const [index, part] of parts.entries()) {
      files.push(path.join(directory, `set.part${index + 1}.rar`));
      await writeFile(files.at(-1), part);
    }
    await archive.test({ volumes: files.slice(1) });
    // A set that stops short, and an iterator that throws.
    await assert.rejects(archive.test({ volumes: parts.slice(1, -1) }), (error) => error.code === "MISSING_VOLUME");
    const thrown = new Error("download failed");
    await assert.rejects(archive.test({ volumes: (function* () { yield parts[1]; throw thrown; })() }),
      (error) => error === thrown);
    // Aborting while the worker waits for a part that never comes ends the call.
    const controller = new AbortController();
    setTimeout(() => controller.abort(), 50);
    await assert.rejects(archive.test({ signal: controller.signal, volumes: (async function* () {
      yield parts[1];
      await new Promise(() => {});
    })() }), (error) => error.name === "AbortError");
    await archive.test({ volumes: parts.slice(1) });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

await check("Node extraction writes links, and skips one that could leave the directory", async () => {
  const bytes = await new RarWriter({ level: 0 })
    .add("data/file.txt", HELLO)
    .addSymlink("data/near", "file.txt")
    .addSymlink("data/far", "../../outside")
    .bytes();
  const directory = await mkdtemp(path.join(os.tmpdir(), "rars-links-"));
  const warnings = [];
  const listen = (warning) => { if (warning.name === "UnsafeLinkWarning") warnings.push(warning.message); };
  process.on("warning", listen);
  try {
    const archive = await RarArchive.open(bytes);
    const written = await archive.extractAll(directory);
    assert.deepEqual(written.map((file) => path.relative(directory, file)).sort(),
      [path.join("data", "file.txt"), path.join("data", "near")].sort());
    assert.equal(await readlink(path.join(directory, "data", "near")), "file.txt");
    assert.deepEqual(new Uint8Array(await readFile(path.join(directory, "data", "near"))), HELLO);
    await assert.rejects(lstat(path.join(directory, "data", "far")));
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /data\/far/);
    // A hard link names an earlier member, which is written first and linked to.
    const hard = path.join(directory, "hard");
    const fixture = await RarArchive.open(path.join(here, "..", "crates/rars/tests/fixtures/rar50/wild/hardlink.rar"));
    const files = await fixture.extractAll(hard);
    assert.equal(files.length, fixture.entries.length);
    const [first, second] = await Promise.all(files.map((file) => stat(file)));
    assert.equal(first.ino, second.ino);
  } finally {
    process.off("warning", listen);
    await rm(directory, { recursive: true, force: true });
  }
});

await check("Node extracts entries once verified, refusing to overwrite by default", async () => {
  const mtime = new Date("2024-05-06T07:08:10Z");
  const bytes = await new RarWriter({ level: 0 })
    .add("top.txt", HELLO, { mtime })
    .add("nested/deep/inner.txt", SECOND, { mtime })
    .add("nested/other.txt", "other").bytes();
  const archive = await RarArchive.open(bytes);
  const directory = await mkdtemp(path.join(os.tmpdir(), "rars-extract-"));
  try {
    const out = path.join(directory, "out");
    const written = await archive.extractAll(out);
    assert.deepEqual(written, ["top.txt", "nested/deep/inner.txt", "nested/other.txt"]
      .map((name) => path.join(out, ...name.split("/"))));
    assert.deepEqual(new Uint8Array(await readFile(path.join(out, "top.txt"))), HELLO);
    assert.equal(await readFile(path.join(out, "nested", "deep", "inner.txt"), "utf8"), decode(SECOND));
    assert.equal((await stat(path.join(out, "top.txt"))).mtime.valueOf(), mtime.valueOf());
    const existing = (error) => error instanceof RarError && error.code === "IO"
      && error.details.systemCode === "EEXIST";
    await writeFile(path.join(out, "top.txt"), "precious");
    await assert.rejects(archive.extractAll(out), existing);
    assert.equal(await readFile(path.join(out, "top.txt"), "utf8"), "precious");
    const renamed = await archive.extractAll(out, { overwrite: "rename", members: ["top.txt"] });
    assert.deepEqual(renamed, [path.join(out, "top(1).txt")]);
    assert.deepEqual(await archive.extractAll(out, { overwrite: true, members: ["top.txt"] }),
      [path.join(out, "top.txt")]);
    assert.deepEqual(new Uint8Array(await readFile(path.join(out, "top.txt"))), HELLO);
    const flat = path.join(directory, "flat");
    assert.deepEqual(await archive.get("nested/deep/inner.txt").extract(flat, { flatten: true }),
      path.join(flat, "inner.txt"));
    // A member that fails verification is never written.
    const damaged = Uint8Array.from(bytes);
    const at = Buffer.from(bytes).indexOf(Buffer.from(SECOND));
    assert.ok(at > 0);
    damaged[at + 2] ^= 0xff;
    const broken = path.join(directory, "broken");
    await assert.rejects((await RarArchive.open(damaged)).extractAll(broken));
    assert.equal(await stat(path.join(broken, "nested", "deep", "inner.txt")).catch(() => undefined), undefined);
    // Entries before it verified and were written.
    assert.deepEqual(new Uint8Array(await readFile(path.join(broken, "top.txt"))), HELLO);
  } finally {
    archive.close();
    await rm(directory, { recursive: true, force: true });
  }
});

await check("directories, links and every time round-trip", async () => {
  const mtime = new Date("2024-01-02T03:04:06Z");
  const atime = new Date("2024-02-03T04:05:06Z");
  const birthtime = new Date("2023-12-01T00:00:00Z");
  for (const format of ["rar29", "rar50"]) {
    const modern = format === "rar50";
    const writer = new RarWriter({ version: format, level: 0 })
      .addDirectory("empty", { mtime })
      .add("file.txt", HELLO, modern ? { mtime, atime, birthtime } : { mtime })
      .addSymlink("link", "file.txt");
    const archive = await RarArchive.open(await writer.bytes());
    const empty = archive.get("empty");
    assert.equal(empty.isDirectory, true, format);
    assert.equal(empty.mtime.valueOf(), mtime.valueOf(), format);
    const link = archive.get("link");
    assert.equal(link.isLink, true, format);
    assert.equal(decode(await link.readLink()), "file.txt", format);
    const file = archive.get("file.txt");
    assert.equal(file.isLink, false);
    await assert.rejects(file.readLink(), (error) => error.code === "INVALID_OPTION");
    if (modern) {
      // Its target is in its header, and it stores no data.
      await assert.rejects(link.bytes(), (error) => error.code === "INVALID_OPTION");
      assert.equal(file.atime.valueOf(), atime.valueOf());
      assert.equal(file.birthtime.valueOf(), birthtime.valueOf());
    }
    archive.close();
  }
  await assert.rejects(new RarWriter({ version: "rar29" }).add("a", "a", { atime: 1 }).bytes(),
    (error) => error instanceof RarError);
  assert.throws(() => new RarWriter().addSymlink("link", ""), TypeError);
  assert.throws(() => new RarWriter().addDirectory("a").addDirectory("a"), (error) => error.code === "DUPLICATE_ENTRY");
});

await check("entries carry the stored host and attributes", async () => {
  // RAR 1.4 records no host and this writer gives it DOS attributes, whatever the mode.
  for (const [format, unixHost, attr] of [["rar14", undefined, 0x20], ["rar29", 3, 0o100640], ["rar50", 1, 0o100640]]) {
    const archive = await RarArchive.open(await new RarWriter({ version: format, level: 0 })
      .add("unix", HELLO, { mode: 0o640 }).add("dos", HELLO).bytes());
    assert.deepEqual(archive.entries.map((entry) => [entry.hostOs, entry.fileAttr]),
      [[unixHost, attr], [unixHost && 0, 0x20]], format);
    archive.close();
  }
});

await check("member comments round-trip", async () => {
  for (const format of ["rar15", "rar29", "rar50"]) {
    const bytes = await new RarWriter({ version: format, level: 0 })
      .add("noted.txt", HELLO, { comment: "a note" })
      .add("raw.txt", HELLO, { comment: text.encode("raw note") })
      .add("plain.txt", HELLO).bytes();
    const archive = await RarArchive.open(bytes);
    assert.equal(decode(await archive.get("noted.txt").readComment()), "a note", format);
    assert.equal(decode(await archive.get("raw.txt").readComment()), "raw note", format);
    assert.equal(await archive.get("plain.txt").readComment(), undefined, format);
    archive.close();
  }
  assert.throws(() => new RarWriter().add("a", "a", { comment: 1 }), TypeError);
});

await check("isRarFile and isRarFileSfx answer for bytes, Blobs and paths", async () => {
  const bytes = await new RarWriter().add("a.txt", "a").bytes();
  const sfx = new Uint8Array(4096 + bytes.length);
  sfx.set(text.encode("MZ"));
  sfx.set(bytes, 4096);
  assert.equal(await isRarFile(bytes), true);
  assert.equal(await isRarFile(new Blob([bytes])), true);
  assert.equal(await isRarFile(text.encode("PK\x03\x04 not a rar")), false);
  assert.equal(await isRarFile(sfx), false);
  assert.equal(await isRarFileSfx(sfx), true);
  assert.equal(await isRarFileSfx(text.encode("no archive here")), false);
  const directory = await mkdtemp(path.join(os.tmpdir(), "rars-probe-"));
  try {
    const file = path.join(directory, "a.rar");
    await writeFile(file, bytes);
    assert.equal(await isRarFile(file), true);
    // An unreadable source is not RAR, as Python's is_rarfile has it.
    assert.equal(await isRarFile(path.join(directory, "missing.rar")), false);
    assert.equal(await isRarFile(directory), false);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

await check("progress reports the engine's stages in bytes", async () => {
  const events = [];
  const bytes = await new RarWriter({ recoveryPercent: 5 }).add("hello.txt", LARGE)
    .bytes({ onProgress: (event) => events.push(event) });
  assert.equal(events[0].total, undefined);
  assert.ok(events.length > 2);
  const phases = new Set(events.map((event) => event.phase));
  assert.ok(phases.has("compressing") && phases.has("protecting"), [...phases].join());
  for (const phase of phases) assert.ok(["compressing", "protecting", "writing"].includes(phase), phase);
  assert.equal(events.at(-1).completed, bytes.length);
  assert.equal(events.at(-1).total, bytes.length);
  const archive = await RarArchive.open(bytes);
  for (const [run, phase] of [
    [(onProgress) => archive.entries[0].bytes({ onProgress }), "reading"],
    [(onProgress) => archive.readMany([archive.entries[0]], { onProgress }), "reading"],
    [(onProgress) => archive.test({ onProgress }), "testing"],
  ]) {
    const seen = [];
    await run((event) => seen.push(event));
    assert.ok(seen.every((event) => event.phase === phase), phase);
    // The engine's events count the member's decoded bytes.
    assert.ok(seen.some((event) => event.total === LARGE.length && event.completed === LARGE.length), phase);
  }
});

await check("a redirection that stores data reads the same with progress", async () => {
  const writer = new RarWriter({ version: "rar50" }).add("large.txt", LARGE).add("hello.txt", HELLO);
  const archive = await RarArchive.open(withSymlinkRecord(await writer.bytes(), "large.txt", "target"));
  const entry = archive.get("large.txt");
  assert.equal(entry.isLink, true);
  assert.equal(decode(await entry.readLink()), "target");
  assert.deepEqual(await entry.bytes(), LARGE);
  assert.deepEqual(await entry.bytes({ onProgress: () => {} }), LARGE);
  assert.deepEqual(await archive.readMany(["hello.txt", "large.txt"], { onProgress: () => {} }), [HELLO, LARGE]);
  // The engine's own events.
  const tested = [];
  await archive.test({ onProgress: (event) => tested.push(event) });
  const both = LARGE.length + HELLO.length;
  assert.ok(tested.some((event) => event.total === both && event.completed === both));
  // Extraction makes a link and never reads the data, which its checksum covers.
  const directory = await mkdtemp(path.join(os.tmpdir(), "rars-data-link-"));
  try {
    await assert.rejects(archive.extractAll(directory), (error) => error.code === "CHECKSUM_MISMATCH");
    await assert.rejects(lstat(path.join(directory, "large.txt")));
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

await check("codec work leaves the Node event loop responsive", async () => {
  const writer = new RarWriter({ version: "rar50", level: 5 });
  writer.add("large.txt", new Uint8Array(4_000_000).fill(120));
  let ticks = 0;
  const timer = setInterval(() => { ticks += 1; }, 1);
  await writer.bytes();
  clearInterval(timer);
  assert.ok(ticks > 0, `expected timer ticks during compression, got ${ticks}`);
});

await check("AbortSignal cancels active work and the runtime recovers", async () => {
  const writer = new RarWriter({ version: "rar50", level: 5 });
  const noisy = Uint8Array.from({ length: 8_000_000 }, (_, index) => (index * 131) & 0xff);
  writer.add("large.bin", noisy);
  const controller = new AbortController();
  const pending = writer.bytes({ signal: controller.signal });
  setTimeout(() => controller.abort(), 5);
  await assert.rejects(pending, (error) => error.name === "AbortError");

  const small = new RarWriter().add("ok.txt", "ok");
  const archive = await RarArchive.open(await small.bytes());
  assert.equal(decode(await archive.entries[0].bytes()), "ok");
});

await check("Node path input and atomic file output work", async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), "rars-js-"));
  try {
    const source = path.join(directory, "source.txt");
    const output = path.join(directory, "output.rar");
    await writeFile(source, HELLO);
    const writer = new RarWriter().addFile("source.txt", source);
    assert.deepEqual(await writer.writeTo(output), [output]);
    const existing = (error) => error instanceof RarError && error.code === "IO"
      && error.details.systemCode === "EEXIST" && /overwrite: true/.test(error.message);
    await writeFile(output, "precious");
    await assert.rejects(writer.writeTo(output), existing);
    assert.equal(await readFile(output, "utf8"), "precious");
    assert.deepEqual(await writer.writeTo(output, { overwrite: true }), [output]);
    assert.ok((await RarArchive.open(output)).entries.length === 1);
    const archive = await RarArchive.open(output);
    assert.deepEqual(await archive.entries[0].bytes(), new Uint8Array(await readFile(source)));

    const split = new RarWriter({ version: "rar50", level: 0, volumeSize: 64 * 1024 })
      .add("large.bin", new Uint8Array(180000).fill(9));
    const paths = await split.writeTo(path.join(directory, "split.rar"));
    assert.ok(paths.length > 1);
    // One existing part refuses the whole set before anything is written.
    for (const part of paths.slice(0, -1)) await rm(part);
    await writeFile(paths.at(-1), "precious");
    await assert.rejects(split.writeTo(path.join(directory, "split.rar")), existing);
    assert.equal(await readFile(paths.at(-1), "utf8"), "precious");
    assert.equal((await readdir(directory)).filter((name) => name.startsWith("split.")).length, 1);
    assert.deepEqual(await split.writeTo(path.join(directory, "split.rar"), { overwrite: true }), paths);
    const volumeArchive = await RarArchive.open(paths[0]);
    assert.equal((await volumeArchive.entries[0].bytes()).length, 180000);
    // The later volumes are found by the names the core gives them.
    assert.deepEqual(volumeArchive.volumePaths, paths);
    const [extracted] = await volumeArchive.extractAll(path.join(directory, "from-set"));
    assert.equal((await readFile(extracted)).length, 180000);
    // Any volume's path opens the set, unless told to read just that file.
    for (const part of paths) {
      const whole = await RarArchive.open(part);
      assert.deepEqual(whole.volumePaths, paths);
      assert.equal(whole.volumeIndex, 0);
      assert.equal((await whole.entries[0].bytes()).length, 180000);
      whole.close();
    }
    const alone = await RarArchive.open(paths[1], { start: "only_this" });
    assert.deepEqual(alone.volumePaths, [paths[1]]);
    assert.equal(alone.volumeIndex, 1);
    alone.close();
    const firstAlone = await RarArchive.open(paths[0], { start: "only_this" });
    assert.deepEqual(firstAlone.volumePaths, [paths[0]]);
    firstAlone.close();
    // A self-extracting first volume counts only if it is one.
    const [start, ...rest] = paths;
    const stub = start.replace(/\.rar$/, ".exe");
    const startBytes = await readFile(start);
    await rm(start);
    await writeFile(stub, "MZ some other program");
    const cutOff = await RarArchive.open(paths[1]);
    assert.deepEqual(cutOff.volumePaths, paths.slice(1));
    cutOff.close();
    await writeFile(stub, Buffer.concat([Buffer.from("MZ"), Buffer.alloc(4096), startBytes]));
    const selfExtracting = await RarArchive.open(paths[1]);
    assert.deepEqual(selfExtracting.volumePaths, [stub, ...rest]);
    selfExtracting.close();
    await rm(stub);
    await writeFile(start, "not an archive");
    await assert.rejects(RarArchive.open(paths[1]),
      (error) => error instanceof RarError && error.details.path === start && error.message.includes(start));
    await writeFile(start, startBytes);
    // Renamed to plain numbers, the volumes follow each other by those.
    const numbered = paths.map((_, index) => path.join(directory, `x_${index + 1}.rar`));
    for (const [index, part] of paths.entries()) await writeFile(numbered[index], await readFile(part));
    for (const part of numbered) {
      const whole = await RarArchive.open(part);
      assert.deepEqual(whole.volumePaths, numbered);
      whole.close();
    }
    const legacy = await new RarWriter({ version: "rar29", level: 0, volumeSize: 64 * 1024 })
      .add("large.bin", new Uint8Array(180000).fill(9)).writeTo(path.join(directory, "old.rar"));
    assert.deepEqual(legacy.map((file) => path.basename(file)), ["old.rar", "old.r00", "old.r01"]);
    const legacyArchive = await RarArchive.open(legacy[0]);
    assert.deepEqual(legacyArchive.volumePaths, legacy);
    await writeFile(path.join(directory, "old.z01"), "a split zip's");
    assert.deepEqual((await RarArchive.open(legacy[2])).volumePaths, legacy);
    assert.equal((await legacyArchive.entries[0].bytes()).length, 180000);
    assert.equal(await isRarFile(paths[0]), true);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

await check("invalid options fail before starting a worker", async () => {
  assert.throws(() => new RarWriter({ level: 6 }), /level/);
  assert.throws(() => new RarWriter({ solid: "yes" }), /boolean/);
  assert.throws(() => new RarWriter().add("../escape", HELLO), /unsafe/);
  const writer = new RarWriter();
  writer.add("a.txt", HELLO);
  assert.throws(() => writer.add("a.txt", HELLO), (error) => error.code === "DUPLICATE_ENTRY");
  writer.close();
  assert.throws(() => writer.add("b.txt", HELLO), (error) => error.code === "CLOSED");
});

await check("read limits cover every format, and open()'s become later calls' defaults", async () => {
  const limited = (error) => error instanceof RarError && error.code === "RESOURCE_LIMIT";
  for (const format of archiveVersions) {
    const bytes = await new RarWriter({ version: format, comment: "comment", level: 0 })
      .add("a.txt", HELLO).add("b.txt", SECOND).bytes();
    for (const key of ["maxHeaderCount", "maxHeaderBytes", "maxMemberOutputBytes", "maxTotalOutputBytes"]) {
      await assert.rejects(RarArchive.open(bytes, { [key]: 0 }), limited, `${format}: ${key}`);
    }
    const archive = await RarArchive.open(bytes, { maxTotalOutputBytes: 7n });
    assert.equal(decode(archive.comment), "comment");
    await assert.rejects(archive.readComment({ maxMemberOutputBytes: 6n }), limited);
    assert.equal(decode(await archive.readComment({ maxTotalOutputBytes: 7 })), "comment");
    await assert.rejects(archive.entries[0].bytes({ maxMemberOutputBytes: HELLO.length - 1 }), limited);
    await assert.rejects(archive.test({ maxTotalOutputBytes: HELLO.length }), limited);
    await assert.rejects(archive.entries[0].bytes({ maxHeaderCount: 0 }), limited);
    // open()'s 7-byte output limit still applies until a call overrides it.
    await assert.rejects(archive.entries[0].bytes(), limited);
    assert.deepEqual(await archive.entries[0].bytes({ maxTotalOutputBytes: HELLO.length }), HELLO);
    await archive.test({ maxTotalOutputBytes: BigInt(HELLO.length + SECOND.length) });
  }
});

await check("read options preserve integer precision and reject invalid limits", async () => {
  const bytes = await new RarWriter().add("a.txt", HELLO).bytes();
  for (const key of ["maxHeaderCount", "maxHeaderBytes", "maxMemberOutputBytes", "maxTotalOutputBytes", "maxRar50DictionaryBytes", "maxRar50BufferedMemberBytes"]) {
    for (const value of [-1, 0.5, Infinity, NaN, 2 ** 53, -1n, 2n ** 64n, "1"]) {
      await assert.rejects(RarArchive.open(bytes, { [key]: value }), (error) => error.code === "INVALID_OPTION");
    }
  }
  const archive = await RarArchive.open(bytes, { maxHeaderBytes: 2n ** 64n - 1n });
  assert.deepEqual(await archive.entries[0].bytes({ maxTotalOutputBytes: 9007199254740993n }), HELLO);
  assert.equal(await archive.readComment(), undefined);
});

await check("custom RAR 3 VM programs run only when allowed", async () => {
  const archive = await RarArchive.open(await readFile(new URL(
    "../crates/rars/tests/fixtures/rar15_40/rarvm/generic_delta_padding_mutation.rar", import.meta.url)));
  await assert.rejects(archive.entries[0].bytes(), (error) => error.code === "UNSUPPORTED_FEATURE");
  assert.equal((await archive.entries[0].bytes({ allowRar3VmPrograms: true })).length, 1048576);
  await assert.rejects(archive.entries[0].bytes({ allowRar3VmPrograms: "yes" }),
    (error) => error.code === "INVALID_OPTION");
});

await check("a missing volume rejects with MISSING_VOLUME, its index and, by path, its name", async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), "rars-missing-"));
  try {
    for (const version of ["rar20", "rar29", "rar50"]) {
      const writer = new RarWriter({ version, level: 0, volumeSize: 4096 });
      for (let index = 0; index < 4; index++) {
        writer.add(`m${index}.bin`, new Uint8Array(3000).map((_, at) => (at * 31 + index) & 255));
      }
      const name = version === "rar50" ? `${version}.part1.rar` : `${version}.rar`;
      const paths = await writer.writeTo(path.join(directory, name));
      assert.ok(paths.length > 3);
      const parts = await Promise.all(paths.map(async (file) => new Uint8Array(await readFile(file))));
      // The second volume, then the third, gone: a first volume left alone, and a run of two.
      for (const missing of [1, 2]) {
        await rm(paths[missing]);
        const inputs = [["path", paths[0], paths[missing]], ["bytes", parts[0], undefined],
          ["volumes", parts.slice(0, missing), undefined]];
        for (const [kind, input, named] of inputs) {
          const label = `${version}, volume ${missing} missing, from ${kind}`;
          const index = kind === "bytes" ? 1 : missing;
          const refused = (error) => {
            assert.ok(error instanceof RarError, label);
            assert.equal(error.code, "MISSING_VOLUME", `${label}: ${error.message}`);
            assert.equal(error.details.volumeIndex, index, label);
            assert.equal(error.details.path, named, label);
            if (named) assert.ok(error.message.endsWith(`: ${named}`), label);
            return true;
          };
          const archive = await RarArchive.open(input);
          if (kind === "path") assert.deepEqual(archive.volumePaths, paths.slice(0, missing), label);
          // A volume on its own still reads what it holds whole.
          if (kind === "bytes" || missing === 1) {
            assert.equal((await archive.entries[0].bytes()).length, 3000, label);
          }
          const cut = archive.entries.find((entry) => entry.isSplitAfter);
          assert.ok(cut, label);
          await assert.rejects(cut.bytes(), refused);
          await assert.rejects(archive.readMany(archive.entries), refused);
          await assert.rejects(archive.test(), refused);
          await assert.rejects(archive.extractAll(path.join(directory, `${version}-${missing}-${kind}`)), refused);
          archive.close();
        }
        await writeFile(paths[missing], parts[missing]);
      }
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

await check("a later volume with a damaged header is named by index and, read from a file, path", async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), "rars-damaged-"));
  try {
    for (const version of ["rar29", "rar50"]) {
      const writer = new RarWriter({ version, level: 0, volumeSize: 4096 })
        .add("large.bin", new Uint8Array(30000).map((_, at) => (at * 31) & 255));
      const name = version === "rar50" ? `${version}.part1.rar` : `${version}.rar`;
      const paths = await writer.writeTo(path.join(directory, name));
      assert.ok(paths.length > 3);
      const parts = await Promise.all(paths.map(async (file) => new Uint8Array(await readFile(file))));
      parts[2][8] ^= 0xff;
      await writeFile(paths[2], parts[2]);
      const named = (label, file) => (error) => {
        assert.ok(error instanceof RarError, label);
        assert.equal(error.details.volumeIndex, 2, `${label}: ${error.message}`);
        assert.equal(error.details.path, file, label);
        assert.ok(error.message.startsWith("in volume 3: "), `${label}: ${error.message}`);
        return true;
      };
      await assert.rejects(RarArchive.open(paths[0]), named(`${version} by path`, paths[2]));
      await assert.rejects(RarArchive.open(parts), named(`${version} as bytes`, undefined));
      const first = await RarArchive.open(parts[0]);
      await assert.rejects(first.test({ volumes: paths.slice(1) }), named(`${version} test`, paths[2]));
      await assert.rejects(first.extractAll(path.join(directory, `${version}-out`), { volumes: paths.slice(1) }),
        named(`${version} extractAll`, paths[2]));
      await assert.rejects(first.test({ volumes: parts.slice(1) }), named(`${version} arriving bytes`, undefined));
      first.close();
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

await check("volumes out of order reject with VOLUME_ORDER and the volume's index", async () => {
  const payload = new Uint8Array(180000).fill(5);
  const outOfOrder = (error) => error instanceof RarError && error.code === "VOLUME_ORDER"
    && error.details.contexts.some((context) => context.kind === "volume" && context.index === 1);
  const directory = await mkdtemp(path.join(os.tmpdir(), "rars-order-"));
  try {
    for (const version of ["rar29", "rar50"]) {
      const writer = new RarWriter({ version, level: 0, volumeSize: 64 * 1024 }).add("large.bin", payload);
      const parts = await writer.volumes();
      assert.ok(parts.length > 2);
      await assert.rejects(RarArchive.open([parts[0], parts[2], parts[1], ...parts.slice(3)]), outOfOrder);
      const first = await RarArchive.open(parts[0]);
      await assert.rejects(first.test({ volumes: [parts[2], parts[1], ...parts.slice(3)] }), outOfOrder);
      // Parts arriving one by one, read as they come.
      async function* swapped() {
        for (const part of [parts[2], parts[1], ...parts.slice(3)]) yield part;
      }
      await assert.rejects(first.extractAll(path.join(directory, `${version}-arriving`), { volumes: swapped() }),
        outOfOrder);
      first.close();

      const paths = await writer.writeTo(path.join(directory, `${version}.rar`));
      const archive = await RarArchive.open(paths[0]);
      await writeFile(paths[1], parts[2]);
      await writeFile(paths[2], parts[1]);
      await assert.rejects(archive.extractAll(path.join(directory, `${version}-out`)), outOfOrder);
      archive.close();
    }
    // RAR 2.0 volumes record no number, so a swap shows only as a broken split member.
    const parts = await new RarWriter({ version: "rar20", level: 0, volumeSize: 64 * 1024 })
      .add("large.bin", payload).volumes();
    await assert.rejects(RarArchive.open([parts[0], parts[2], parts[1], ...parts.slice(3)]),
      (error) => error.code === "INVALID_ARCHIVE"
        && error.details.contexts.some((context) => context.kind === "volume"));
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

await check("RAR5 decoder and volume budgets reach WASM", async () => {
  const limited = (error) => error.code === "RESOURCE_LIMIT";
  const compressed = await new RarWriter({ version: "rar50", level: 5 }).add("a.txt", HELLO).bytes();
  const archive = await RarArchive.open(compressed);
  await assert.rejects(archive.entries[0].bytes({ maxRar50DictionaryBytes: 0 }), limited);
  const filtered = await RarArchive.open(await readFile(new URL(
    "../crates/rars/tests/fixtures/rar50/filter_e8.rar", import.meta.url)));
  const expected = await filtered.entries[0].bytes();
  assert.ok(expected.length > 0);
  assert.deepEqual(await filtered.entries[0].bytes({ maxRar50BufferedMemberBytes: 0 }), expected);
  const payload = new Uint8Array(180000).fill(9);
  for (const format of ["rar14", "rar29", "rar50", "rar70"]) {
    const writer = new RarWriter({ version: format, level: 0, volumeSize: 64 * 1024 }).add("a.bin", payload);
    const modern = format === "rar50" || format === "rar70";
    if (modern) writer.add("b.txt", SECOND);
    const parts = await writer.volumes();
    const volumes = await RarArchive.open(parts);
    await assert.rejects(volumes.entries[0].bytes({ maxTotalOutputBytes: payload.length - 1 }), limited);
    await assert.rejects(volumes.test({ maxMemberOutputBytes: payload.length - 1 }), limited);
    assert.deepEqual(await volumes.entries[0].bytes({ maxTotalOutputBytes: payload.length }), payload);
    // b.txt starts after a.bin has filled the first volumes.
    if (modern) {
      const last = volumes.get("b.txt");
      assert.equal(last.volumeIndex, parts.length - 1);
      assert.deepEqual(await last.bytes({ maxTotalOutputBytes: SECOND.length }), SECOND);
    }
  }
});

await check("legacy filename views preserve bytes and Unicode names", async () => {
  const raw = new Uint8Array([99, 97, 102, 130, 46, 116, 120, 116]);
  for (const format of archiveVersions) {
    const modern = format === "rar50" || format === "rar70";
    const name = modern ? "café.txt" : raw;
    const bytes = await new RarWriter({ version: format, level: 0 }).add(name, HELLO).bytes();
    const archive = await RarArchive.open(bytes, { legacyNameEncoding: "cp850" });
    assert.equal(archive.entries[0].name, "café.txt");
    assert.deepEqual(archive.entries[0].nameBytes, modern ? text.encode(name) : raw);
    assert.deepEqual(await archive.get("café.txt").bytes(), HELLO);
    assert.deepEqual(await archive.get(archive.entries[0].nameBytes).bytes(), HELLO);
  }
  const bytes = await new RarWriter({ version: "rar29", level: 0 })
    .add(new Uint8Array([129]), HELLO).bytes();
  await assert.rejects(RarArchive.open(bytes, { legacyNameEncoding: "windows-1252" }),
    (error) => error.code === "INVALID_OPTION");
  await assert.rejects(RarArchive.open(bytes, { legacyNameEncoding: "bogus" }),
    (error) => error.code === "INVALID_OPTION");
  const parts = await new RarWriter({ version: "rar29", level: 0, volumeSize: 64000 })
    .add(raw, new Uint8Array(180000).fill(9)).volumes();
  const archive = await RarArchive.open(parts, { legacyNameEncoding: "cp850" });
  assert.equal(archive.entries[0].name, "café.txt");
  assert.equal((await archive.get("café.txt").bytes()).length, 180000);
});


await check("detect resolves legacy filenames across a volume set", async () => {
  const writer = new RarWriter({ version: "rar29", level: 0, volumeSize: 64000 });
  writer.add("cover.jpg", new Uint8Array(66000));
  const names = ["cover.jpg"];
  // "漫画/第1話/ページ" in CP932.
  const prefix = [0x96, 0x9f, 0x89, 0xe6, 0x2f, 0x91, 0xe6, 0x31,
    0x98, 0x62, 0x2f, 0x83, 0x79, 0x81, 0x5b, 0x83, 0x57];
  for (let index = 1; index <= 20; index++) {
    const suffix = `${String(index).padStart(2, "0")}.jpg`;
    names.push(`漫画/第1話/ページ${suffix}`);
    writer.add(new Uint8Array([...prefix, ...text.encode(suffix)]), new Uint8Array(10000).fill(index));
  }
  const parts = await writer.volumes();
  assert.ok(parts.length > 1);
  const first = await RarArchive.open(parts[0], { legacyNameEncoding: "detect" });
  assert.equal(first.legacyNameEncoding, null);
  const archive = await RarArchive.open(parts, { legacyNameEncoding: "detect" });
  assert.equal(archive.legacyNameEncoding, "cp932");
  assert.deepEqual(archive.entries.map((entry) => entry.name), names);
  assert.equal((await archive.get(names.at(-1)).bytes())[0], 20);

  const directory = await mkdtemp(path.join(os.tmpdir(), "rars-detect-"));
  try {
    await archive.extractAll(directory);
    assert.equal((await readFile(path.join(directory, names.at(-1))))[0], 20);
    const streamed = path.join(directory, "streamed");
    await first.extractAll(streamed, { volumes: parts.slice(1) });
    assert.equal((await readFile(path.join(streamed, names.at(-1))))[0], 20);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }

  const ascii = await new RarWriter({ version: "rar29", level: 0 }).add("page.jpg", HELLO).bytes();
  const asciiArchive = await RarArchive.open(ascii, { legacyNameEncoding: "detect" });
  assert.equal(asciiArchive.legacyNameEncoding, null);
  assert.equal(asciiArchive.entries[0].name, "page.jpg");
});


await check("aggregate writer memory policy crosses the worker boundary", async () => {
  for (const format of ["rar50", "rar70"]) {
    const expected = await new RarWriter({ version: format, level: 0 }).add("member", LARGE).bytes();
    const writer = new RarWriter({ version: format, level: 0, memoryLimit: 16n << 20n }).add("member", LARGE);
    assert.deepEqual(await writer.bytes(), expected);
    assert.deepEqual(await writer.bytes(), expected);
    const denied = new RarWriter({ version: format, level: 0, memoryLimit: 0 }).add("member", HELLO);
    for (let i = 0; i < 2; i++) {
      await assert.rejects(denied.bytes(), (error) => {
        assert.equal(error.code, "RESOURCE_LIMIT");
        assert.equal(error.details.limitBytes, "0");
        assert.ok(BigInt(error.details.requiredBytes) > 0n);
        return true;
      });
    }
    const volumes = await new RarWriter({ version: format, level: 0, memoryLimit: 16n << 20n, volumeSize: 2048 })
      .add("member", LARGE).volumes();
    assert.ok(volumes.length > 1);
  }
  for (const format of ["rar13", "rar14", "rar15", "rar20", "rar29", "rar30", "rar40"]) {
    const expected = await new RarWriter({ version: format, level: 0 }).add("member", HELLO).bytes();
    const limited = await new RarWriter({ version: format, level: 0, memoryLimit: 1 }).add("member", HELLO).bytes();
    assert.deepEqual(limited, expected);
  }
  const parts = await new RarWriter({ version: "rar29", level: 0, memoryLimit: 1, volumeSize: 2048 })
    .add("member", LARGE).volumes();
  assert.ok(parts.length > 1);
  assert.throws(() => new RarWriter({ version: "rar14", level: 0, memoryLimit: 0, volumeSize: 2048 }),
    (error) => error instanceof RarError && error.code === "INVALID_OPTION");
  assert.throws(() => new RarWriter({ maxMemoryBytes: 0 }), /now called memoryLimit/);
});

await check("bounded WASM encryption and recovery retain readable output", async () => {
  for (const encryptHeaders of [false, true]) {
    const writer = new RarWriter({ version: "rar50", level: 0, password: "secret",
      encryptHeaders, recoveryPercent: 10, memoryLimit: 32 * 1024 * 1024 })
      .add("member", LARGE);
    const bytes = await writer.bytes();
    const archive = await RarArchive.open(bytes, { password: "secret" });
    assert.deepEqual(await archive.get("member").bytes(), LARGE);
    archive.close();
    const volumes = await new RarWriter({ version: "rar50", level: 0, password: "secret",
      encryptHeaders, recoveryPercent: 10, memoryLimit: 32 * 1024 * 1024, volumeSize: 2048 })
      .add("member", LARGE).volumes();
    assert.ok(volumes.length > 1);
    const set = await RarArchive.open(volumes, { password: "secret" });
    assert.deepEqual(await set.get("member").bytes(), LARGE);
    set.close();
  }
});

await check("bounded WASM compressed solid and filtered output preserves bytes", async () => {
  const numeric = new Uint8Array(32768 * 4);
  const view = new DataView(numeric.buffer);
  for (let n = 0; n < 32768; n++) view.setUint32(n * 4, (n * 71) % 32749, true);
  for (const solid of [false, true]) {
    const options = { version: "rar50", level: 3, solid };
    const expected = await new RarWriter(options).add("member-0", numeric).bytes();
    const actual = await new RarWriter({ ...options, memoryLimit: 256 * 1024 * 1024 })
      .add("member-0", numeric).bytes();
    assert.deepEqual(actual, expected);
    const archive = await RarArchive.open(actual);
    assert.deepEqual(await archive.get("member-0").bytes(), numeric);
    archive.close();
  }
});

console.log(`\n${passed} checks passed`);
