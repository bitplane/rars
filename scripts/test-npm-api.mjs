// Test the source API without rebuilding WASM or starting a worker.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const source = await readFile(new URL("../npm-src/api.js", import.meta.url));
const { createApi } = await import(`data:text/javascript;base64,${source.toString("base64")}`);
const { RarWriter } = createApi({
  prepareEntryData: (data) => data,
  setErrorFactory() {},
});

for (const name of [(value) => value, (value) => new TextEncoder().encode(value)]) {
  const writer = new RarWriter().add(name("a"), new Uint8Array([1]))
    .add(name("b"), new Uint8Array([2]));
  assert.equal(writer.rename(name("a"), name("a")), writer);
  assert.deepEqual(writer.names, [name("a"), name("b")]);
  assert.throws(() => writer.rename(name("a"), name("b")),
    (error) => error.code === "DUPLICATE_ENTRY");
  assert.deepEqual(writer.names, [name("a"), name("b")]);
  assert.throws(() => writer.rename(name("missing"), name("b")),
    (error) => error.code === "ENTRY_NOT_FOUND");
  writer.rename(name("a"), name("c"));
  assert.deepEqual(writer.names, [name("c"), name("b")]);
}
console.log("npm source API rename checks passed");

// Decoding can make a Unicode name and a legacy byte name look identical.
const { RarArchive } = createApi({
  prepareArchiveSources: async (input) => [input],
  setErrorFactory() {},
  request: async (_, { readOptions }) => ({
    legacyNameEncoding: readOptions.legacyNameEncoding === "detect" ? "windows-1252" : "cp850",
    entries: [
      { index: 0, name: "café", nameBytes: new TextEncoder().encode("café") },
      { index: 1, name: "café", nameBytes: new Uint8Array([99, 97, 102, 130]) },
    ],
  }),
});
for (const [requested, resolved] of [["cp850", "cp850"], ["detect", "windows-1252"]]) {
  const decoded = await RarArchive.open(new Uint8Array(), { legacyNameEncoding: requested });
  assert.equal(decoded.legacyNameEncoding, resolved);
  assert.throws(() => { decoded.legacyNameEncoding = "utf-8"; }, TypeError);
  assert.throws(() => decoded.get("café"), (error) => error.code === "AMBIGUOUS_ENTRY");
  assert.equal(decoded.getAll("café").length, 2);
  assert.equal(decoded.get(new Uint8Array([99, 97, 102, 130])).index, 1);
  assert.equal(decoded.get("missing"), undefined);
}
console.log("npm decoded-name ambiguity checks passed");

// Repeated raw names are distinct entries; names select the last one.
const duplicateRequests = [];
const batchRequests = [];
const { RarArchive: DuplicateArchive } = createApi({
  prepareArchiveSources: async (input) => [input],
  setErrorFactory() {},
  request: async (operation, payload) => {
    if (operation === "open") return { entries: [
      { index: 0, name: "same", nameBytes: new TextEncoder().encode("same"), size: 5 },
      { index: 1, name: "same", nameBytes: new TextEncoder().encode("same"), size: 6 },
    ] };
    if (operation === "readMany") {
      batchRequests.push([payload.indices, payload.readOptions, payload.password]);
      return payload.indices.map((index) => new Uint8Array([index]));
    }
    duplicateRequests.push(payload.index);
    return new Uint8Array([payload.index]);
  },
});
for (const settings of [{}, { legacyNameEncoding: "cp850" }]) {
  const archive = await DuplicateArchive.open(new Uint8Array(), settings);
  assert.equal(archive.get("same").index, 1);
  assert.equal(archive.get("same").size, 6);
  const selected = archive.getAll("same");
  selected.pop();
  assert.equal(archive.getAll("same").length, 2);
  assert.equal(archive.get("same").index, 1);
  for (const entry of archive.getAll("same")) {
    assert.deepEqual(await entry.bytes(), new Uint8Array([entry.index]));
  }
  assert.deepEqual(await archive.readMany([archive.entries[0], "same", archive.entries[1]], {
    maxTotalOutputBytes: 11, password: "secret",
  }), [new Uint8Array([0]), new Uint8Array([1]), new Uint8Array([1])]);
  const other = await DuplicateArchive.open(new Uint8Array(), settings);
  await assert.rejects(archive.readMany([other.entries[0]]), (error) => error.code === "INVALID_OPTION");
  await assert.rejects(archive.readMany(["missing"]), (error) => error.code === "ENTRY_NOT_FOUND");
  archive.close();
  await assert.rejects(archive.readMany([]), (error) => error.code === "CLOSED");
}
assert.deepEqual(duplicateRequests, [0, 1, 0, 1]);
assert.deepEqual(batchRequests, [
  [[0, 1, 1], {maxTotalOutputBytes: 11}, "secret"],
  [[0, 1, 1], {legacyNameEncoding: "cp850", maxTotalOutputBytes: 11}, "secret"],
]);
console.log("npm duplicate member identity checks passed");

// Index only immutable display names; raw bytes and a replaced public entry
// array must retain their existing lookup behavior.
const mutable = await DuplicateArchive.open(new Uint8Array());
mutable.entries[0].nameBytes[0] = "l".charCodeAt(0);
assert.equal(mutable.get("same").index, 1);
assert.equal(mutable.get(new TextEncoder().encode("lame")).index, 0);
mutable.entries = Object.freeze([mutable.entries[0]]);
assert.equal(mutable.get("same").index, 0);
assert.equal(mutable.getAll("same").length, 1);
mutable.close();
assert.throws(() => mutable.get("same"), (error) => error.code === "CLOSED");
console.log("npm indexed-name ownership checks passed");

// The handwritten API validates and forwards workspace limits without a WASM build.
const quotaRequests = [];
const { RarArchive: QuotaArchive } = createApi({
  prepareArchiveSources: async (input) => [input],
  setErrorFactory() {},
  request: async (operation, payload) => {
    quotaRequests.push([operation, payload.readOptions]);
    return { entries: [] };
  },
});
const quotaArchive = await QuotaArchive.open(new Uint8Array(), { maxReaderWorkspaceBytes: 8192n });
await quotaArchive.test({ maxReaderWorkspaceBytes: 4096 });
await quotaArchive.readComment({ maxReaderWorkspaceBytes: 2048n });
await quotaArchive.test();
await quotaArchive.test({ maxHeaderCount: 9 });
assert.deepEqual(quotaRequests, [
  ["open", { maxReaderWorkspaceBytes: 8192n }],
  ["test", { maxReaderWorkspaceBytes: 4096 }],
  ["readComment", { maxReaderWorkspaceBytes: 2048n }],
  // What open() was given carries to later calls, field by field.
  ["test", { maxReaderWorkspaceBytes: 8192n }],
  ["test", { maxReaderWorkspaceBytes: 8192n, maxHeaderCount: 9 }],
]);
for (const value of [-1, 0.5, Number.MAX_SAFE_INTEGER + 1, -1n, 1n << 64n]) {
  await assert.rejects(QuotaArchive.open(new Uint8Array(), { maxReaderWorkspaceBytes: value }),
    (error) => error.code === "INVALID_OPTION");
}
quotaRequests.length = 0;
await quotaArchive.test({ allowRar3VmPrograms: true });
assert.deepEqual(quotaRequests, [["test", { maxReaderWorkspaceBytes: 8192n, allowRar3VmPrograms: true }]]);
await assert.rejects(quotaArchive.test({ allowRar3VmPrograms: 1 }),
  (error) => error.code === "INVALID_OPTION");
console.log("npm reader workspace forwarding checks passed");

// Each call takes the options its types document, and refuses any other name before any work.
{
  const requests = [];
  const { RarArchive, RarWriter, checkPassword, repair, repairVolumes } = createApi({
    prepareArchiveSources: async (input) => [input],
    prepareEntryData: (data) => data,
    prepareOutputPath: (output) => output,
    volumeFeed: () => ({ close() {} }),
    setErrorFactory() {},
    request: async (operation, payload, options) => {
      requests.push([operation, options]);
      return {
        entries: [{ index: 0, name: "a", nameBytes: new Uint8Array([97]), isLink: true }],
        names: [], ids: [], written: ["out/a"], skipped: [], undetermined: [], opens: true, correct: 0,
      };
    },
  });
  const data = new Uint8Array();
  const archive = await RarArchive.open(data, { salvage: true });
  const [entry] = archive.entries;
  const writer = new RarWriter().add("a", data);
  const set = new RarWriter({ volumeSize: 1000 }).add("a", data);
  const signal = new AbortController().signal;
  const call = { signal, onProgress() {} };
  const operation = { ...call, password: "pw" };
  const read = {
    ...operation, legacyNameEncoding: "cp437", maxHeaderCount: 1, maxHeaderBytes: 1,
    maxMemberOutputBytes: 1, maxTotalOutputBytes: 1, maxReaderWorkspaceBytes: 1,
    maxRar50DictionaryBytes: 1, maxRar50BufferedMemberBytes: 1, allowRar3VmPrograms: true, salvage: true,
  };
  const onMemberError = () => {};
  const extract = {
    ...read, overwrite: "rename", flatten: true, restoreTimes: false, restoreModes: false, symlinks: "all",
  };
  const target = { ...call, output: "out", overwrite: true };
  const times = { mtime: 1, atime: 1, birthtime: 1, mode: 0o644, comment: "note" };
  const calls = [
    ["RarArchive.open", (options) => RarArchive.open(data, options), { ...read, firstVolumeOnly: true }],
    ["entry.bytes", (options) => entry.bytes(options), { ...read, onMemberError }],
    ["entry.readLink", (options) => entry.readLink(options), read],
    ["entry.readComment", (options) => entry.readComment(options), read],
    ["entry.extract", (options) => entry.extract("out", options), extract],
    ["archive.readMany", (options) => archive.readMany([entry], options), { ...read, onMemberError }],
    ["archive.extractAll", (options) => archive.extractAll("out", options), { ...extract, members: [entry] }],
    ["archive.extractAll", (options) => archive.extractAll("out", options),
      { ...extract, onMemberError, keepBroken: true }],
    ["archive.readComment", (options) => archive.readComment(options), read],
    ["archive.test", (options) => archive.test(options), { ...read, onMemberError }],
    ["RarWriter.fromArchive", (options) => RarWriter.fromArchive(archive, options),
      { ...read, preserve: false, maxStagedBytes: 1 }],
    ["writer.bytes", async (options) => writer.bytes(options), operation],
    ["writer.volumes", async (options) => set.volumes(options), operation],
    ["writer.writeTo", async (options) => writer.writeTo("out.rar", options), { ...operation, overwrite: true }],
    ["checkPassword", (options) => checkPassword(data, ["pw"], options), { ...read, allowTruncated: true }],
    ["repair", (options) => repair(data, options), { ...target, password: "pw" }],
    ["repairVolumes", (options) => repairVolumes([data], options), target],
    ["writer.add", async (options) => new RarWriter().add("b", data, options), times],
    ["writer.addDirectory", async (options) => new RarWriter().addDirectory("b", options), times],
    ["writer.addSymlink", async (options) => new RarWriter().addSymlink("b", "a", options),
      { ...times, targetIsDirectory: true }],
  ];
  for (const [name, run, documented] of calls) {
    await run(documented);
    await run();
    requests.length = 0;
    for (const unknown of ["maxTotalOutputByte", "threads"]) {
      await assert.rejects(run({ [unknown]: 1 }),
        (error) => error instanceof TypeError && error.message.includes(JSON.stringify(unknown)), name);
    }
    assert.deepEqual(requests, [], name);
  }
  const fed = await RarArchive.open(data);
  const volumes = [data];
  await fed.test({ volumes });
  await fed.extractAll("out", { volumes });
  // An option of another call is unknown too.
  await assert.rejects(archive.readMany([entry], { overwrite: true }), TypeError);
  await assert.rejects(repairVolumes([data], { password: "pw" }), TypeError);
}
console.log("npm unknown option checks passed");
