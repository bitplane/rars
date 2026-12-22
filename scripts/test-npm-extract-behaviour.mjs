import assert from "node:assert/strict";
import { lstat, mkdir, mkdtemp, readdir, readFile, readlink, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { FILE_COPY, HARD_LINK, redirect, renamed } from "./npm-test-headers.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const { RarArchive, RarWriter } = await import(
  pathToFileURL(path.join(here, "..", "npm", "node", "index.js")));
const table = path.join(here, "..", "crates", "rars", "tests", "fixtures", "extract_behaviour.json");
const { cases } = JSON.parse(await readFile(table, "utf8"));
// "io" is any other filesystem error: which errno a file and directory clash gives is the OS's choice.
const errors = {
  any: () => true,
  exists: (error) => error.code === "IO" && error.details?.systemCode === "EEXIST",
  invalid: (error) => error.code === "INVALID_ARCHIVE",
  io: (error) => error.code === "IO",
  unsafe: (error) => error.code === "UNSAFE_ENTRY_NAME" && error.message.endsWith("crosses symlink"),
};
const placeholder = (index, name) => String.fromCharCode("q".charCodeAt(0) + index).repeat(name.length);

async function build(members) {
  const writer = new RarWriter({ version: "rar50", level: 0 });
  const repeats = [];
  const redirects = [];
  for (const member of members) {
    const kind = ["file", "directory", "symlink", "hardlink", "copy"].find((kind) => kind in member);
    let name = member[kind];
    if (member.repeat) name = placeholder(repeats.push(name) - 1, name);
    const options = "mtime" in member ? { mtime: member.mtime } : {};
    if ("mode" in member) options.mode = (kind === "directory" ? 0o040000 : 0o100000) | parseInt(member.mode, 8);
    if (kind === "file") {
      writer.add(name, member.data, options);
    } else if (kind === "directory") {
      writer.addDirectory(name, options);
    } else {
      writer.addSymlink(name, member.target, options);
      if (kind !== "symlink") redirects.push([name, kind === "hardlink" ? HARD_LINK : FILE_COPY]);
    }
  }
  let bytes = await writer.bytes();
  for (const [name, kind] of redirects) bytes = redirect(bytes, name, kind);
  for (const [index, name] of repeats.entries()) bytes = renamed(bytes, placeholder(index, name), name);
  return bytes;
}

async function layOut(root, existing = {}) {
  await mkdir(root);
  for (const [name, entry] of Object.entries(existing)) {
    const file = path.join(root, ...name.split("/"));
    if (typeof entry === "object" && entry.directory) {
      await mkdir(file, { recursive: true });
    } else if (typeof entry === "object" && entry.symlink) {
      await symlink(entry.symlink, file);
    } else {
      await mkdir(path.dirname(file), { recursive: true });
      await writeFile(file, entry);
    }
  }
}

// Every path under `directory`, without entering links to directories, as `readdir` would.
async function walk(directory, prefix = "") {
  const names = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const name = path.join(prefix, entry.name);
    names.push(name);
    if (entry.isDirectory()) names.push(...await walk(path.join(directory, entry.name), name));
  }
  return names;
}

async function observed(root, expected) {
  const found = {};
  for (const name of (await walk(root)).sort()) {
    const relative = name.split(path.sep).join("/");
    if (relative.startsWith(".rars-extract")) continue;
    const file = path.join(root, name);
    const info = await lstat(file);
    const want = typeof expected[relative] === "object" ? expected[relative] : {};
    if (info.isSymbolicLink()) {
      found[relative] = { symlink: await readlink(file) };
      continue;
    }
    const entry = info.isDirectory() ? { directory: true } : { data: await readFile(file, "utf8") };
    if ("links" in want) entry.links = info.nlink;
    if ("mtime" in want) entry.mtime = Math.floor(info.mtimeMs / 1000);
    if ("mode" in want) entry.mode = (info.mode & 0o777).toString(8);
    found[relative] = entry;
  }
  return found;
}

const normalised = (tree) => Object.fromEntries(Object.entries(tree)
  .map(([name, entry]) => [name, typeof entry === "string" ? { data: entry } : entry]));

const temporary = await mkdtemp(path.join(os.tmpdir(), "rars-behaviour-"));
let passed = 0;
const failed = [];
try {
  for (const [index, testCase] of cases.entries()) {
    if (testCase.unix && process.platform === "win32") {
      console.log(`  skip ${testCase.name}: symlinks and modes are Unix only`);
      continue;
    }
    if (testCase.windows && process.platform === "win32") {
      console.log(`  skip ${testCase.name}: ${testCase.windows}`);
      continue;
    }
    const out = path.join(temporary, `out-${index}`);
    await layOut(out, testCase.existing);
    const archive = await RarArchive.open(await build(testCase.members));
    try {
      const extracting = archive.extractAll(out, testCase.options);
      if (testCase.error) {
        await assert.rejects(extracting, errors[testCase.error], testCase.name);
      } else {
        await extracting;
      }
      const expected = normalised(testCase.tree);
      assert.deepEqual(await observed(out, expected), expected, testCase.name);
    } catch (error) {
      failed.push(error);
      console.log(`  FAIL ${testCase.name}`);
      continue;
    }
    passed += 1;
    console.log(`  ok  ${testCase.name}`);
  }
  if (failed.length) throw new AggregateError(failed, `${failed.length} shared extraction behaviour cases failed`);
} finally {
  await rm(temporary, { recursive: true, force: true });
}
console.log(`${passed} shared extraction behaviour cases passed`);
