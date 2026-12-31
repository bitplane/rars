import assert from "node:assert/strict";
import { lstat, mkdtemp, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { FILE_COPY, HARD_LINK, redirect, renamed } from "./npm-test-headers.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const { RarArchive, RarWriter } = await import(
  pathToFileURL(path.join(here, "..", "npm", "node", "index.js")));

let passed = 0;
async function check(name, body) {
  if (process.platform === "win32") {
    console.log(`  skip ${name}: modes and symlinks are Unix only`);
    return;
  }
  await body();
  passed += 1;
  console.log(`  ok  ${name}`);
}

const temporary = await mkdtemp(path.join(os.tmpdir(), "rars-modes-"));
let directories = 0;
const fresh = () => path.join(temporary, `out-${directories++}`);
const modeOf = async (file) => (await lstat(file)).mode & 0o777;
const exists = (file) => lstat(file).then(() => true, () => false);

async function modesArchive() {
  return RarArchive.open(await new RarWriter({ level: 0 })
    .add("run.sh", "run", { mode: 0o100750 })
    .add("secret.txt", "secret", { mode: 0o100400 })
    .addDirectory("private", { mode: 0o040700 })
    .add("private/inner.txt", "inner", { mode: 0o100604 })
    .bytes());
}

try {
  await check("Node extraction restores Unix modes", async () => {
    const archive = await modesArchive();
    const out = fresh();
    await archive.extractAll(out);
    assert.equal(await modeOf(path.join(out, "run.sh")), 0o750);
    assert.equal(await modeOf(path.join(out, "secret.txt")), 0o400);
    assert.equal(await modeOf(path.join(out, "private")), 0o700);
    assert.equal(await modeOf(path.join(out, "private", "inner.txt")), 0o604);
    const one = fresh();
    await archive.get("run.sh").extract(one);
    assert.equal(await modeOf(path.join(one, "run.sh")), 0o750);
  });

  await check("a directory's mode loses what the umask clears and a file's does not", async () => {
    const archive = await RarArchive.open(await new RarWriter({ level: 0 })
      .addDirectory("d777", { mode: 0o040777 })
      .addDirectory("d1777", { mode: 0o041777 })
      .addDirectory("d700", { mode: 0o040700 })
      .add("f777", "f777", { mode: 0o100777 })
      .bytes());
    const umask = process.umask(0o027);
    const out = fresh();
    try {
      await archive.extractAll(out);
    } finally {
      process.umask(umask);
    }
    for (const [name, mode] of [["d777", 0o750], ["d1777", 0o750], ["d700", 0o700], ["f777", 0o777]]) {
      assert.equal((await lstat(path.join(out, name))).mode & 0o7777, mode, name);
    }
    for (const name of ["d777", "d1777", "d700"]) {
      assert.deepEqual(await readdir(path.join(out, name)), [], `${name} keeps no probe`);
    }
  });

  await check("restoreModes: false keeps the umask defaults", async () => {
    const archive = await modesArchive();
    const umask = process.umask(0o022);
    const out = fresh();
    const one = fresh();
    try {
      await archive.extractAll(out, { restoreModes: false });
      await archive.get("secret.txt").extract(one, { restoreModes: false });
    } finally {
      process.umask(umask);
    }
    for (const name of ["run.sh", "secret.txt", "private/inner.txt"]) {
      assert.equal(await modeOf(path.join(out, ...name.split("/"))), 0o644, name);
    }
    assert.equal(await modeOf(path.join(one, "secret.txt")), 0o644);
    assert.equal(await modeOf(path.join(out, "private")), 0o755);
  });

  await check("a hard link and a copy of an unreadable file keep their modes", async () => {
    for (const [kind, nlink, mode] of [[HARD_LINK, 2, 0o200], [FILE_COPY, 1, 0o640]]) {
      const bytes = redirect(await new RarWriter({ level: 0 })
        .add("source.txt", "source", { mode: 0o100200 })
        .addSymlink("linked.txt", "source.txt", { mode: 0o100640 })
        .bytes(), "linked.txt", kind);
      const out = fresh();
      await (await RarArchive.open(bytes)).extractAll(out);
      assert.equal(await modeOf(path.join(out, "source.txt")), 0o200, kind);
      assert.equal(await modeOf(path.join(out, "linked.txt")), mode, kind);
      assert.equal((await lstat(path.join(out, "linked.txt"))).nlink, nlink, kind);
    }
  });

  await check("a hard link to its own path leaves the file its contents and its mode", async () => {
    const bytes = await new RarWriter({ level: 0 })
      .add("source.txt", "source", { mode: 0o100200 })
      .addSymlink("linked.txt", "source.txt", { mode: 0o100640 })
      .bytes();
    const archive = await RarArchive.open(renamed(redirect(bytes, "linked.txt", HARD_LINK), "linked.txt", "source.txt"));
    const out = fresh();
    await archive.extractAll(out, { overwrite: true });
    assert.deepEqual(await readdir(out), ["source.txt"]);
    assert.equal(await modeOf(path.join(out, "source.txt")), 0o200);
    assert.equal((await lstat(path.join(out, "source.txt"))).size, 6);
  });

  await check("symlinks: \"skip\" leaves symlinks out, without a warning, and keeps hard links", async () => {
    const warnings = [];
    const listen = (warning) => { if (warning.name === "UnsafeLinkWarning") warnings.push(warning); };
    process.on("warning", listen);
    try {
      for (const version of ["rar50", "rar29"]) {
        const archive = await RarArchive.open(await new RarWriter({ version, level: 0 })
          .add("data/file.txt", "data")
          .addSymlink("data/near", "file.txt")
          .addSymlink("data/far", "../../outside")
          .bytes());
        const out = fresh();
        const written = await archive.extractAll(out, { symlinks: "skip" });
        assert.deepEqual(written, [path.join(out, "data", "file.txt")], version);
        assert.equal(await exists(path.join(out, "data", "near")), false, version);
        assert.equal(await exists(path.join(out, "data", "far")), false, version);
        await assert.rejects(archive.get("data/near").extract(fresh(), { symlinks: "skip" }),
          (error) => error.code === "ENTRY_NOT_FOUND", version);
      }
      await new Promise((resolve) => setImmediate(resolve));
      assert.deepEqual(warnings, []);
    } finally {
      process.off("warning", listen);
    }
    const fixture = await RarArchive.open(path.join(here, "..", "crates/rars/tests/fixtures/rar50/wild/hardlink.rar"));
    const files = await fixture.extractAll(fresh(), { symlinks: "skip" });
    const [first, second] = await Promise.all(files.map((file) => stat(file)));
    assert.equal(first.ino, second.ino);
  });

  await check("a hard link to a symlink left out fails as its own member", async () => {
    const bytes = redirect(await new RarWriter({ level: 0 })
      .add("target.txt", "target")
      .addSymlink("sym", "target.txt")
      .addSymlink("hard", "sym")
      .add("after.txt", "after")
      .bytes(), "hard", HARD_LINK);
    const out = fresh();
    const failed = [];
    const written = await (await RarArchive.open(bytes))
      .extractAll(out, { symlinks: "skip", onMemberError: (error) => failed.push(error) });
    assert.equal(failed.length, 1);
    assert.match(failed[0].message, /'hard'.*symbolic link left out/);
    assert.equal(await exists(path.join(out, "hard")), false);
    assert.ok(written.includes(path.join(out, "after.txt")));
    assert.equal(await readFile(path.join(out, "after.txt"), "utf8"), "after");
  });

  async function linksArchive(victim) {
    return RarArchive.open(await new RarWriter({ level: 0 })
      .add("file.txt", "file")
      .addSymlink("inside", "file.txt")
      .addSymlink("up", "../outside")
      .addSymlink("lone", victim)
      .addSymlink("abs", victim, { targetIsDirectory: true })
      .add("up/file.txt", "under")
      .add("abs/file.txt", "under")
      .bytes());
  }

  async function watchingWarnings(body) {
    const warnings = [];
    const listen = (warning) => { if (warning.name === "UnsafeLinkWarning") warnings.push(warning); };
    process.on("warning", listen);
    try {
      await body();
      await new Promise((resolve) => setImmediate(resolve));
    } finally {
      process.off("warning", listen);
    }
    return warnings;
  }

  const { mkdir, readlink } = await import("node:fs/promises");
  const isDirectory = async (file) => (await lstat(file)).isDirectory();

  await check("inside links are made, the rest warn, and a member under a made link replaces it", async () => {
    const victim = fresh();
    await mkdir(victim);
    const out = fresh();
    const warnings = await watchingWarnings(async () => {
      await (await linksArchive(victim)).extractAll(out);
    });
    assert.equal(warnings.length, 3);
    assert.equal(await readlink(path.join(out, "inside")), "file.txt");
    assert.equal(await exists(path.join(out, "lone")), false);
    for (const name of ["up", "abs"]) {
      assert.ok(await isDirectory(path.join(out, name)), name);
      assert.equal(await readFile(path.join(out, name, "file.txt"), "utf8"), "under");
    }
    assert.deepEqual(await readdir(victim), []);
  });

  await check("symlinks: \"all\" makes every link as stored and writes through none", async () => {
    const victim = fresh();
    await mkdir(victim);
    const out = fresh();
    const warnings = await watchingWarnings(async () => {
      await (await linksArchive(victim)).extractAll(out, { symlinks: "all" });
    });
    assert.deepEqual(warnings, []);
    assert.equal(await readlink(path.join(out, "inside")), "file.txt");
    assert.equal(await readlink(path.join(out, "lone")), victim);
    for (const name of ["up", "abs"]) {
      assert.ok(await isDirectory(path.join(out, name)), name);
      assert.equal(await readFile(path.join(out, name, "file.txt"), "utf8"), "under");
    }
    assert.deepEqual(await readdir(victim), []);
    assert.equal(await exists(path.join(out, "..", "outside")), false);
  });

  await check("a member under a link left by an earlier call is refused, whatever the policy", async () => {
    const victim = fresh();
    await mkdir(victim);
    const out = fresh();
    const link = await new RarWriter({ level: 0 }).addSymlink("link", victim).bytes();
    await (await RarArchive.open(link)).extractAll(out, { symlinks: "all" });
    const under = await RarArchive.open(await new RarWriter({ level: 0 })
      .add("ok.txt", "ok").add("link/sub/file.txt", "under").bytes());
    for (const overwrite of [false, true, "rename"]) {
      const refused = await under.extractAll(out, { overwrite }).then(() => undefined, (error) => error);
      assert.equal(refused?.code, "UNSAFE_ENTRY_NAME");
      assert.equal(refused.message,
        "while extracting entry 'link/sub/file.txt': unsafe archive path crosses symlink");
      assert.equal(refused.written.length, 1);
      assert.deepEqual(await readdir(victim), []);
      await rm(refused.written[0]);
    }
    assert.equal(await readlink(path.join(out, "link")), victim);
  });

  await check("a hard link to a symlink leading outside is never one to the file there", async () => {
    const victim = fresh();
    await writeFile(victim, "outside");
    const bytes = redirect(await new RarWriter({ level: 0 })
      .addSymlink("link", victim).addSymlink("hard", "link").bytes(), "hard", HARD_LINK);
    for (const overwrite of [false, true, "rename"]) {
      const out = fresh();
      const archive = await RarArchive.open(bytes);
      const names = ["link", "hard"];
      if (overwrite !== false) await archive.extractAll(out, { symlinks: "all" });
      if (overwrite === "rename") names.push("link(1)", "hard(1)");
      await archive.extractAll(out, { symlinks: "all", overwrite });
      assert.deepEqual((await readdir(out)).sort(), names.sort());
      for (const name of names) assert.equal(await readlink(path.join(out, name)), victim, name);
    }
    assert.equal((await lstat(victim)).nlink, 1);
  });

  await check("a member under a hard link to a made link is refused", async () => {
    const victim = fresh();
    await mkdir(victim);
    const bytes = redirect(await new RarWriter({ level: 0 })
      .addSymlink("link", victim).addSymlink("hard", "link").add("hard/file.txt", "under").bytes(),
    "hard", HARD_LINK);
    await assert.rejects((await RarArchive.open(bytes)).extractAll(fresh(), { symlinks: "all" }),
      (error) => error.code === "UNSAFE_ENTRY_NAME");
    assert.deepEqual(await readdir(victim), []);
  });

  await check("symlinks takes only its three values", async () => {
    const archive = await linksArchive(fresh());
    await assert.rejects(archive.extractAll(fresh(), { symlinks: "none" }), TypeError);
    await assert.rejects(archive.extractAll(fresh(), { symlinks: true }), TypeError);
  });

  await check("a hostile member name is rewritten inside as unrar does", async () => {
    for (const [name, expected] of [
      ["../escape.txt", "escape.txt"],
      ["a/../../escape.txt", "escape.txt"],
      ["/etc/passwd", "etc/passwd"],
      ["a/b/../..", undefined],
    ]) {
      const placeholder = "p".repeat(name.length);
      const bytes = renamed(await new RarWriter({ level: 0 }).add(placeholder, "owned").bytes(),
        placeholder, name);
      const out = fresh();
      const written = await (await RarArchive.open(bytes)).extractAll(out);
      if (expected === undefined) {
        assert.deepEqual(written, [], name);
      } else {
        assert.deepEqual(written, [path.join(out, ...expected.split("/"))], name);
        assert.equal(await readFile(written[0], "utf8"), "owned", name);
      }
      assert.equal(await exists(path.join(out, "..", "escape.txt")), false, name);
    }
    const placeholder = "pp";
    const bytes = renamed(await new RarWriter({ level: 0 }).add(placeholder, "owned").bytes(),
      placeholder, "..");
    await assert.rejects((await RarArchive.open(bytes)).extractAll(fresh()),
      (error) => error.code === "UNSAFE_ENTRY_NAME");
  });
} finally {
  await rm(temporary, { recursive: true, force: true });
}

console.log(`${passed} extraction mode checks passed`);
