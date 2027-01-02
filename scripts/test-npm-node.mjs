// Exercise the production Node adapters with real workers and filesystem I/O.
// Codec output is controlled, so these regressions need no WASM rebuild.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { lstat, mkdir, mkdtemp, readFile, readdir, readlink, rm, stat, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { toCommonJs } from "./npm-cjs.mjs";
import { HARD_LINK, JUNCTION, redirect } from "./npm-test-headers.mjs";

const sources = new URL("../npm-src/", import.meta.url);
// The built engine, whose volume naming the stub below forwards to.
const builtWasm = new URL("../npm/node/wasm/rars_wasm.js", import.meta.url);
const temporary = await mkdtemp(path.join(os.tmpdir(), "rars-node-adapters-"));

async function stageNodeAdapter(directory, worker) {
  const node = path.join(directory, "node");
  await mkdir(path.join(node, "wasm"), { recursive: true });
  await writeFile(path.join(directory, "package.json"), '{ "type": "module" }\n');
  // The CommonJS twins come from scripts/build-npm.sh's converter.
  for (const [source, target] of [["api", "api"], ["client", "client"], ["worker-engine", "worker-engine"],
    ["node-index", "index"]]) {
    const module = await readFile(new URL(`${source}.js`, sources), "utf8");
    await writeFile(path.join(node, `${target}.js`), module);
    await writeFile(path.join(node, `${target}.cjs`), toCommonJs(module));
  }
  await writeFile(path.join(node, "worker.cjs"), worker ?? await readFile(new URL("node-worker.cjs", sources)));
  await writeFile(path.join(node, "wasm", "package.json"), '{ "type": "commonjs" }\n');
  return node;
}

try {
  const lifetime = path.join(temporary, "lifetime");
  await stageNodeAdapter(lifetime, `
    const { parentPort } = require("node:worker_threads");
    parentPort.on("message", ({ id }) => {
      setTimeout(() => parentPort.postMessage({ id, result: Uint8Array.of(id) }), id === 1 ? 5 : 100);
    });
  `);
  for (const commonjs of [false, true]) {
    const runner = path.join(lifetime, commonjs ? "run.cjs" : "run.mjs");
    await writeFile(runner, `
      ${commonjs ? 'const { RarWriter } = require("./node/index.cjs");' : 'import { RarWriter } from "./node/index.js";'}
      const writer = new RarWriter().add("file.txt", "data");
      Promise.all([writer.bytes(), writer.bytes()]).then(([first, second]) => {
        if (first[0] !== 1 || second[0] !== 2) throw new Error("incorrect worker results");
        console.log("both queued operations completed");
      }).catch((error) => { console.error(error); process.exitCode = 1; });
    `);
    // No timer or other referenced handle in the child can hide premature exit.
    const child = spawnSync(process.execPath, [runner], { encoding: "utf8", timeout: 10_000 });
    assert.ifError(child.error);
    assert.equal(child.status, 0, child.stderr);
    assert.equal(child.stdout.trim(), "both queued operations completed", commonjs ? "CommonJS lifetime" : "ESM lifetime");
  }
  console.log("npm real Node queued-worker lifetime checks passed (ESM and CommonJS)");

  // A member report comes while the operation still runs, so it must not let the
  // process exit; and later volumes reach the engine through the feed.
  const reports = path.join(temporary, "reports");
  await stageNodeAdapter(reports, `
    const { parentPort, receiveMessageOnPort } = require("node:worker_threads");
    parentPort.on("message", ({ id, operation, payload }) => {
      if (operation === "open") {
        parentPort.postMessage({ id, result: { entries: [], family: "rar50" } });
      } else if (payload.volumeFeed === undefined) {
        parentPort.postMessage({ id, memberError: { code: "CRC_MISMATCH", message: "member failed" } });
        setTimeout(() => parentPort.postMessage({ id, result: null }), 100);
      } else {
        const { port, flag } = payload.volumeFeed;
        port.postMessage({});
        Atomics.wait(flag, 0, 0);
        const volume = receiveMessageOnPort(port).message.bytes;
        parentPort.postMessage(volume?.[0] === 7
          ? { id, result: null }
          : { id, error: { code: "CORRUPT_DATA", message: "the feed did not bring the volume" } });
      }
    });
  `);
  for (const commonjs of [false, true]) {
    const runner = path.join(reports, commonjs ? "run.cjs" : "run.mjs");
    await writeFile(runner, `
      ${commonjs ? 'const { RarArchive } = require("./node/index.cjs");' : 'import { RarArchive } from "./node/index.js";'}
      (async () => {
        const archive = await RarArchive.open(Uint8Array.of(0));
        const seen = [];
        await archive.test({ onMemberError: (error) => seen.push(error.message) });
        await archive.test({ volumes: [Uint8Array.of(7)] });
        console.log(seen.join(","));
      })().catch((error) => { console.error(error); process.exitCode = 1; });
    `);
    const child = spawnSync(process.execPath, [runner], { encoding: "utf8", timeout: 10_000 });
    assert.ifError(child.error);
    assert.equal(child.status, 0, child.stderr);
    assert.equal(child.stdout.trim(), "member failed", commonjs ? "CommonJS reports" : "ESM reports");
  }
  console.log("npm real Node member reports and volume feeds checked (ESM and CommonJS)");

  const node = await stageNodeAdapter(path.join(temporary, "volumes"));
  // The stub supplies one distinct byte per volume. Only the codec is replaced:
  // the public API, worker engine, path planning and writes are production code.
  await writeFile(path.join(node, "wasm", "rars_wasm.js"), `
    // Volume names come from the core, through the built engine.
    exports.volumeNames = require(${JSON.stringify(fileURLToPath(builtWasm))}).volumeNames;
    exports.RarBuilder = class {
      constructor(options) { this.total = options.volumeSize; }
      addBytes() {}
      toVolumes() { return Array.from({ length: this.total }, (_, index) => Uint8Array.of(index)); }
      free() {}
    };
  `);
  const { RarWriter } = await import(pathToFileURL(path.join(node, "index.js")));

  async function writeVolumes(directory, firstName, total, format = "rar29") {
    await mkdir(directory, { recursive: true });
    return new RarWriter({ version: format, level: 0, volumeSize: total }).add("file.txt", "data")
      .writeTo(path.join(directory, firstName));
  }

  for (const firstName of ["archive", "archive.rar"]) {
    const directory = path.join(temporary, `legacy-${firstName}.parent.with.dots`);
    const actual = await writeVolumes(directory, firstName, 3);
    assert.deepEqual(actual, [firstName, "archive.r00", "archive.r01"].map((name) => path.join(directory, name)));
    assert.deepEqual((await readdir(directory)).sort(), [firstName, "archive.r00", "archive.r01"].sort());
    for (const [index, file] of actual.entries()) assert.deepEqual(await readFile(file), Buffer.of(index));
  }

  // RAR follows the case of the first extension, and unrar looks only for that name.
  // Directories are numbered, as names differing only in case are one directory on macOS.
  const cases = [["archive.RAR", "R"], ["archive.Rar", "R"], ["archive.rAR", "r"]];
  for (const [index, [firstName, later]] of cases.entries()) {
    const directory = path.join(temporary, `legacy-case-${index}`);
    const actual = await writeVolumes(directory, firstName, 3);
    assert.deepEqual(actual, [firstName, `archive.${later}00`, `archive.${later}01`].map((name) => path.join(directory, name)));
  }
  {
    const directory = path.join(temporary, "rar50-upper");
    const actual = await writeVolumes(directory, "archive.RAR", 2, "rar50");
    assert.deepEqual(actual, [1, 2].map((index) => path.join(directory, `archive.part${index}.RAR`)));
  }

  // RAR 4 rolls .r99 on to .s00, and so on up to .z99.
  const maximum = path.join(temporary, "legacy-maximum");
  const paths = await writeVolumes(maximum, "archive.rar", 901);
  assert.equal(paths[100], path.join(maximum, "archive.r99"));
  assert.equal(paths[101], path.join(maximum, "archive.s00"));
  assert.equal(paths.at(-1), path.join(maximum, "archive.z99"));
  assert.equal((await readdir(maximum)).length, 901);
  assert.deepEqual(await readFile(paths.at(-1)), Buffer.of(900));
  assert.equal((await writeVolumes(path.join(temporary, "legacy-upper"), "archive.RAR", 102)).at(-1),
    path.join(temporary, "legacy-upper", "archive.S00"));

  for (const [caseIndex, [firstName, total, message]] of [
    ["archive.rar", 902, /run out after \.z99/],
    ["archive.r00", 3, /paths must be distinct/],
    ["archive.R00", 3, /paths must be distinct/],
  ].entries()) {
    const directory = path.join(temporary, `refusal-${caseIndex}`);
    await mkdir(directory);
    const first = path.join(directory, firstName);
    const existing = path.join(directory, "archive.r99");
    await writeFile(first, "original first");
    await writeFile(existing, "original last");
    await assert.rejects(writeVolumes(directory, firstName, total), (error) =>
      error.code === "INVALID_OPTION" && message.test(error.message));
    assert.equal(await readFile(first, "utf8"), "original first");
    assert.equal(await readFile(existing, "utf8"), "original last");
    assert.deepEqual((await readdir(directory)).sort(), [firstName, "archive.r99"].sort());
  }

  for (const format of ["rar50", "rar70"]) {
    const directory = path.join(temporary, format);
    const actual = await writeVolumes(directory, "archive.part01.rar", 3, format);
    assert.deepEqual(actual, [1, 2, 3].map((index) => path.join(directory, `archive.part0${index}.rar`)));
    for (const [index, file] of actual.entries()) assert.deepEqual(await readFile(file), Buffer.of(index));
  }
  await assert.rejects(new RarWriter({ version: "rar29", level: 0, volumeSize: 1 }).add("file.txt", "data")
    .writeTo(""), (error) => error.code === "INVALID_OPTION" && /needs a file name/.test(error.message));
  console.log("npm production Node volume naming, output and preservation checks passed");

  // Counts the worker's publish attempts, so numbering that restarts at 1 for each repeat shows.
  const counted = path.join(temporary, "counted");
  const attempts = path.join(counted, "attempts");
  const countingNode = await stageNodeAdapter(counted, `
    {
      const fs = require("node:fs");
      const link = fs.linkSync;
      let tries = 0;
      fs.linkSync = (...args) => {
        fs.writeFileSync(${JSON.stringify(attempts)}, String(++tries));
        return link(...args);
      };
    }
    ${await readFile(new URL("node-worker.cjs", sources), "utf8")}
  `);
  await writeFile(path.join(countingNode, "wasm", "rars_wasm.js"),
    `module.exports = require(${JSON.stringify(fileURLToPath(builtWasm))});\n`);
  {
    const { RarArchive, RarWriter: Writer } = await import(pathToFileURL(path.join(countingNode, "index.js")));
    const writer = new Writer({ level: 0 });
    for (let index = 0; index < 40; index++) writer.add(`d${index}/x.txt`, String(index));
    const out = path.join(counted, "out");
    const written = await (await RarArchive.open(await writer.bytes()))
      .extractAll(out, { flatten: true, overwrite: "rename" });
    assert.equal(written.at(-1), path.join(out, "x(39).txt"));
    assert.equal(await readFile(attempts, "utf8"), "40");
  }
  console.log("npm Node repeated renames resume from the last number taken");

  {
    const refusing = path.join(temporary, "no-metadata");
    const node = await stageNodeAdapter(refusing, `
      {
        const fs = require("node:fs");
        for (const name of ["utimesSync", "chmodSync", "fchmodSync"]) {
          fs[name] = () => { throw Object.assign(new Error("not on this drive"), { code: "EPERM" }); };
        }
      }
      ${await readFile(new URL("node-worker.cjs", sources), "utf8")}
    `);
    await writeFile(path.join(node, "wasm", "rars_wasm.js"),
      `module.exports = require(${JSON.stringify(fileURLToPath(builtWasm))});\n`);
    const { RarArchive, RarWriter: Writer } = await import(pathToFileURL(path.join(node, "index.js")));
    const mtime = new Date("2024-05-06T07:08:10Z");
    const archive = await RarArchive.open(await new Writer({ level: 0 })
      .addDirectory("dir", { mtime, mode: 0o040700 })
      .add("dir/early.txt", "early", { mtime, mode: 0o100750 })
      .add("late.txt", "late", { mtime, mode: 0o100200 })
      .bytes());
    const out = path.join(refusing, "out");
    const names = [path.join("dir", "early.txt"), "late.txt"];
    assert.deepEqual(await archive.extractAll(out), names.map((name) => path.join(out, name)));
    assert.equal(await readFile(path.join(out, "dir", "early.txt"), "utf8"), "early");
    assert.equal(await readFile(path.join(out, "late.txt"), "utf8"), "late");
  }
  console.log("npm Node extraction goes on where times and modes are refused");

  for (const code of ["EPERM", "ENOTSUP"]) {
    const unlinked = path.join(temporary, `no-links-${code}`);
    const node = await stageNodeAdapter(unlinked, `
      {
        const fail = () => { throw Object.assign(new Error("no hard links here"),
          { code: ${JSON.stringify(code)}, errno: -1, syscall: "link" }); };
        require("node:fs").linkSync = fail;
        require("node:fs/promises").link = async () => fail();
      }
      ${await readFile(new URL("node-worker.cjs", sources), "utf8")}
    `);
    await writeFile(path.join(node, "wasm", "rars_wasm.js"),
      `module.exports = require(${JSON.stringify(fileURLToPath(builtWasm))});\n`);
    const { RarArchive, RarWriter: Writer } = await import(pathToFileURL(path.join(node, "index.js")));
    const mtime = new Date("2024-05-06T07:08:10Z");
    const built = path.join(unlinked, "built.rar");
    await new Writer({ level: 0 })
      .add("run.sh", "run", { mtime, mode: 0o100750 })
      .addSymlink("linked.sh", "run.sh")
      .add("hidden.txt", "hidden", { mtime, mode: 0o100200 })
      .addSymlink("linked.txt", "hidden.txt")
      .writeTo(built);
    const bytes = ["linked.sh", "linked.txt"].reduce(
      (data, name) => redirect(data, name, HARD_LINK), await readFile(built));
    const archive = await RarArchive.open(bytes);
    const out = path.join(unlinked, "out");
    const names = ["run.sh", "linked.sh", "hidden.txt", "linked.txt"];
    assert.deepEqual(await archive.extractAll(out), names.map((name) => path.join(out, name)), code);
    assert.deepEqual((await readdir(out)).sort(), [...names].sort(), "no temporary file is left");
    for (const [name, mode] of [["run.sh", 0o750], ["linked.sh", 0o750], ["hidden.txt", 0o200], ["linked.txt", 0o200]]) {
      const info = await stat(path.join(out, name));
      assert.equal(info.mtime.valueOf(), mtime.valueOf(), name);
      if (process.platform !== "win32") assert.equal(info.mode & 0o777, mode, name);
    }
    assert.equal(await readFile(path.join(out, "linked.sh"), "utf8"), "run");

    await writeFile(path.join(out, "run.sh"), "precious");
    const exists = (error) => error.code === "IO" && error.details.systemCode === "EEXIST";
    await assert.rejects(archive.extractAll(out), exists);
    await assert.rejects(new Writer().add("a.txt", "a").writeTo(built), exists);
    assert.equal(await readFile(path.join(out, "run.sh"), "utf8"), "precious");
    assert.deepEqual((await readdir(out)).sort(), [...names].sort(), "a refusal leaves no temporary file");
    const members = ["run.sh", "linked.sh"];
    assert.deepEqual(await archive.extractAll(out, { members, overwrite: "rename" }),
      ["run(1).sh", "linked(1).sh"].map((name) => path.join(out, name)));
    assert.deepEqual(await archive.extractAll(out, { members, overwrite: true }),
      members.map((name) => path.join(out, name)));
    assert.equal(await readFile(path.join(out, "linked.sh"), "utf8"), "run");

    if (process.platform !== "win32") {
      const outside = path.join(unlinked, "outside.txt");
      await writeFile(outside, "outside");
      const chained = redirect(await new Writer({ level: 0 })
        .addSymlink("link", outside).addSymlink("hard", "link").bytes(), "hard", HARD_LINK);
      const into = path.join(unlinked, "chained");
      const extracting = (await RarArchive.open(chained)).extractAll(into, { symlinks: "all" });
      if (process.platform === "linux") {
        await assert.rejects(extracting, (error) => error.details.systemCode === code);
        assert.deepEqual(await readdir(into), ["link"]);
      } else {
        await extracting;
        assert.equal(await readlink(path.join(into, "hard")), outside);
      }
    }
  }
  console.log("npm Node extraction and output work without hard links");

  {
    const unlinked = path.join(temporary, "no-symlinks");
    const node = await stageNodeAdapter(unlinked, `
      {
        const fs = require("node:fs");
        const refuse = (syscall) => { throw Object.assign(new Error("refused"), { code: "EPERM", errno: -1, syscall }); };
        fs.symlinkSync = () => refuse("symlink");
        const { mkdirSync } = fs;
        fs.mkdirSync = (file, options) => path.basename(file) === "refused" ? refuse("mkdir") : mkdirSync(file, options);
      }
      ${await readFile(new URL("node-worker.cjs", sources), "utf8")}
    `);
    await writeFile(path.join(node, "wasm", "rars_wasm.js"),
      `module.exports = require(${JSON.stringify(fileURLToPath(builtWasm))});\n`);
    const { RarArchive, RarWriter: Writer } = await import(pathToFileURL(path.join(node, "index.js")));
    const archive = await RarArchive.open(await new Writer({ level: 0 })
      .add("a.txt", "a").addSymlink("link", "a.txt").add("b.txt", "b").add("refused/c.txt", "c").bytes());
    const out = path.join(unlinked, "out");
    const failed = [];
    const onMemberError = (error) => failed.push([error.member, error.code, error.details.systemCode]);
    const refused = (syscall) => (error) => error.code === "IO" && error.details.syscall === syscall;
    assert.deepEqual(await archive.extractAll(out, { members: ["a.txt", "link", "b.txt"], onMemberError }),
      ["a.txt", "b.txt"].map((name) => path.join(out, name)));
    assert.deepEqual(failed.splice(0), [["link", "IO", "EPERM"]]);
    await assert.rejects(archive.extractAll(out, { members: ["link"] }), refused("symlink"));
    await assert.rejects(archive.extractAll(out, { members: ["refused/c.txt"], onMemberError }), refused("mkdir"));
    assert.deepEqual(failed, [], "only the symlink is gone past");
  }
  console.log("npm Node extraction goes on past a refused symlink");

  // 255 bytes is the longest name most file systems allow.
  const long = path.join(temporary, "long");
  const longNode = await stageNodeAdapter(path.join(temporary, "long-names"));
  await writeFile(path.join(longNode, "wasm", "rars_wasm.js"),
    `module.exports = require(${JSON.stringify(fileURLToPath(builtWasm))});\n`);
  const { RarArchive, RarWriter: Writer } = await import(pathToFileURL(path.join(longNode, "index.js")));
  await mkdir(long);
  const name = `${"n".repeat(251)}.rar`;
  await new Writer().add(name, "inner").writeTo(path.join(long, name));
  const archive = await RarArchive.open(await readFile(path.join(long, name)));
  const out = path.join(long, "out");
  assert.deepEqual(await archive.extractAll(out), [path.join(out, name)]);
  assert.equal(await readFile(path.join(out, name), "utf8"), "inner");
  assert.deepEqual(await readdir(out), [name], "no temporary file is left");
  assert.deepEqual((await readdir(long)).sort(), [name, "out"].sort());
  console.log("npm Node output takes names as long as the file system allows");

  // The worker told it runs on Windows, where a junction's target reads back as absolute.
  // Links already there hold a Windows target as text, which a Unix file system keeps as it is.
  if (process.platform !== "win32") {
    const drives = path.join(temporary, "drives");
    const windowsNode = await stageNodeAdapter(drives, `
      {
        const fs = require("node:fs");
        const path = require("node:path");
        Object.defineProperty(process, "platform", { value: "win32" });
        const { symlinkSync, readlinkSync } = fs;
        const junctions = new Map();
        fs.symlinkSync = (to, file, type) => {
          symlinkSync(to, file);
          if (type !== "junction") return;
          const absolute = path.resolve(path.dirname(file), to).replaceAll("/", "\\\\");
          junctions.set(file, "C:" + absolute + "\\\\");
        };
        fs.readlinkSync = (file) => junctions.get(file) ?? readlinkSync(file);
      }
      ${await readFile(new URL("node-worker.cjs", sources), "utf8")}
    `);
    await writeFile(path.join(windowsNode, "wasm", "rars_wasm.js"),
      `module.exports = require(${JSON.stringify(fileURLToPath(builtWasm))});\n`);
    const windows = await import(pathToFileURL(path.join(windowsNode, "index.js")));
    const unix = { RarArchive };
    const there = (file) => lstat(file).then(() => true, () => false);

    const through = await new Writer({ level: 0 }).addSymlink("link", "there/x").bytes();
    let folders = 0;
    const madeThrough = async (engine, target) => {
      const root = path.join(drives, `out-${folders++}`);
      await mkdir(root);
      await symlink(target, path.join(root, "there"));
      await (await engine.RarArchive.open(through)).extractAll(root);
      return there(path.join(root, "link"));
    };
    for (const target of ["C:/data", "C:\\data", "c:data", "C:", "//server/share/data",
      "\\\\server\\share\\data", "//?/C:/data", "\\\\?\\C:\\data", "/data"]) {
      assert.equal(await madeThrough(windows, target), false, target);
    }
    assert.equal(await madeThrough(windows, "sub"), true);
    for (const target of ["C:/data", "c:data", "C:"]) {
      assert.equal(await madeThrough(unix, target), true, `${target} is a name on Unix`);
    }

    let bytes = await new Writer({ level: 0 })
      .add("real/file.txt", "data")
      .addSymlink("near", "real")
      .addSymlink("sub/far", "../real")
      .addSymlink("one", "near/file.txt")
      .addSymlink("two", "sub/far/file.txt")
      .bytes();
    for (const name of ["near", "sub/far"]) bytes = redirect(bytes, name, JUNCTION);
    const root = path.join(drives, "junctions");
    await (await windows.RarArchive.open(bytes)).extractAll(root);
    for (const name of ["one", "two"]) {
      assert.equal(await readFile(path.join(root, name), "utf8"), "data", name);
    }
    console.log("npm Node takes an existing link to a Windows drive as leading outside");
  }
} finally {
  await rm(temporary, { recursive: true, force: true });
}
