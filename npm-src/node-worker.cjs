const { parentPort, threadId } = require("node:worker_threads");
const fs = require("node:fs/promises");
const path = require("node:path");
const os = require("node:os");
const wasm = require("./wasm/rars_wasm.js");
const { startWorker } = require("./worker-engine.cjs");

function volumePaths(firstPath, total, format) {
  if (!path.parse(firstPath).base) {
    throw new TypeError("volume output needs a file name");
  }
  // The core names them, as the CLI and Python do.
  const directory = path.dirname(firstPath);
  const paths = wasm.volumeNames(path.basename(firstPath), total, format)
    .map((name) => path.join(directory, name));
  // Volume discovery is case insensitive, and these names must also remain
  // distinct on case-insensitive filesystems (e.g. archive.R00 vs archive.r00).
  if (new Set(paths.map((file) => path.resolve(file).toLowerCase())).size !== paths.length) {
    throw new TypeError("volume output paths must be distinct");
  }
  return paths;
}

// What writeTo() raises for an existing file without { overwrite: true }, shaped as
// Node's own EEXIST so it reaches callers as an IO RarError like any other.
function alreadyExists(target) {
  return Object.assign(
    new Error(`${target} already exists; pass { overwrite: true } to replace it`),
    { code: "EEXIST", errno: -os.constants.errno.EEXIST, syscall: "open", path: target },
  );
}

async function refuseExisting(target) {
  try {
    await fs.lstat(target);
  } catch (error) {
    if (error.code === "ENOENT") return;
    throw error;
  }
  throw alreadyExists(target);
}

// Whether two paths name one directory entry, as `A` and `a` do on a disk that ignores case.
// Two hard links to one file are two entries.
function sameEntry(left, right) {
  if (left === right) return true;
  const fsSync = require("node:fs");
  const look = (file) => fsSync.lstatSync(file, { bigint: true, throwIfNoEntry: false });
  const [a, b] = [look(left), look(right)];
  if (a === undefined || b === undefined || a.ino !== b.ino || a.dev !== b.dev) return false;
  const [from, to] = [left, right].map((file) => fsSync.realpathSync.native(path.dirname(file)));
  if (from !== to) return false;
  const [first, second] = [path.basename(left), path.basename(right)];
  const names = first === second ? [] : fsSync.readdirSync(to);
  return !(names.includes(first) && names.includes(second));
}

// Some drives refuse to set times or modes, which costs a file nothing else.
function whereAllowed(set) {
  try { set(); } catch {}
}

// Gives `source` the name `target` as well, only where nothing is, so a file that appears
// meanwhile survives: EEXIST. A filesystem without hard links gets an exclusive copy, which
// keeps that guarantee, and carries the times itself as copying doesn't. Returns whether it linked.
function linkOrCopy(source, target) {
  const fsSync = require("node:fs");
  try {
    fsSync.linkSync(source, target);
    return true;
  } catch (error) {
    if (error.code === "EEXIST") throw error;
  }
  fsSync.copyFileSync(source, target, fsSync.constants.COPYFILE_EXCL);
  const { atimeMs, mtimeMs } = fsSync.statSync(source);
  whereAllowed(() => fsSync.utimesSync(target, atimeMs / 1000, mtimeMs / 1000));
  return false;
}

// link() elsewhere, as on macOS, links what a symlink points at. A copy would hold that too.
function linkSymlink(source, target) {
  const fsSync = require("node:fs");
  if (["linux", "android", "win32"].includes(process.platform)) fsSync.linkSync(source, target);
  else fsSync.symlinkSync(fsSync.readlinkSync(source), target);
}

// Marks the error of a symlink the file system refuses, which the engine can go on past.
function makeSymlink(to, file, type) {
  try {
    require("node:fs").symlinkSync(to, file, type);
  } catch (error) {
    // EISDIR is what Node reports for a Windows drive without symlinks.
    error.refusedSymlink = ["EPERM", "ENOTSUP", "ENOSYS", "EISDIR"].includes(error.code);
    throw error;
  }
}

// The same for every name of one file, or undefined when nothing has the name.
function identify(file) {
  const fsSync = require("node:fs");
  const quiet = { bigint: true, throwIfNoEntry: false };
  let found = fsSync.lstatSync(file, quiet);
  if (found === undefined) return undefined;
  // A link that leads nowhere is still there.
  try { found = fsSync.statSync(file, quiet) ?? found; } catch {}
  return `${found.dev}:${found.ino}`;
}

// What the core asks of the folder a volume set goes into, to find what an older, longer
// set leaves past the new one: the names in it, which file a name is, and a file's bytes.
async function setFolder(directory) {
  const fsSync = require("node:fs");
  return [
    await fs.readdir(directory).catch(() => []),
    (name) => identify(path.join(directory, name)),
    (name) => new Uint8Array(fsSync.readFileSync(path.join(directory, name))),
  ];
}

let temporaries = 0;
// A new name beside `target`. It leaves out the target's own, which can be as long as the
// file system allows.
function temporaryBeside(target) {
  const name = `.rars-${process.pid}-${threadId}-${Date.now()}-${temporaries++}.tmp`;
  return path.join(path.dirname(target), name);
}

async function writeAtomic(target, bytes, overwrite) {
  if (!overwrite) await refuseExisting(target);
  const temporary = temporaryBeside(target);
  try {
    await fs.writeFile(temporary, bytes, { flag: "wx" });
    if (overwrite) {
      await fs.rename(temporary, target);
      return;
    }
    try {
      linkOrCopy(temporary, target);
    } catch (error) {
      throw error.code === "EEXIST" ? alreadyExists(target) : error;
    }
    await fs.unlink(temporary);
  } catch (error) {
    await fs.unlink(temporary).catch(() => {});
    throw error;
  }
}

// `target` with (n) before the last dot of its name, or at its end when it has none, so
// .bashrc becomes (1).bashrc, as the core numbers it.
function numbered(target, n) {
  const name = path.basename(target);
  const dot = name.lastIndexOf(".");
  const split = dot === -1 ? name.length : dot;
  return path.join(path.dirname(target), `${name.slice(0, split)}(${n})${name.slice(split)}`);
}

let probes = 0;
// The bits of 0o777 a directory made in `parent` keeps: the umask, or a default ACL, clears
// the rest. Reading the umask itself means setting it, which races every thread creating
// files.
function keptDirectoryBits(fsSync, parent) {
  for (let attempt = 0; attempt < 16; attempt++) {
    const probe = path.join(parent, `.rars-mode-${process.pid}-${threadId}-${probes++}`);
    try {
      fsSync.mkdirSync(probe, 0o777);
    } catch (error) {
      if (error.code === "EEXIST") continue;
      throw error;
    }
    try {
      return fsSync.lstatSync(probe).mode & 0o777;
    } finally {
      fsSync.rmdirSync(probe);
    }
  }
  throw alreadyExists(parent);
}

// Writes verified entries under `directory`, as Python's extractall does: an existing file
// is refused unless overwrite is true, or kept with the new one beside it as name(N).ext
// under "rename". Directory times are set last, after their contents are written.
// A file takes its mode through its own descriptor before it is published; a mode denying
// its owner read waits for the end, as do directories', set deepest first and less what
// the umask clears, as unrar 7.20's are.
function extractor(directory, { overwrite, flatten, restoreTimes, restoreModes }) {
  const root = path.resolve(directory);
  const written = new Set();
  const directories = [];
  const modes = restoreModes && process.platform !== "win32";
  // By path: one placed again since is no longer the file its mode was for, and may be a link.
  const lateModes = new Map();
  const skipped = [];
  // Where each stored path went, for hard links and copies that name an earlier member.
  const created = new Map();
  // Output paths members were stored for, to refuse a repeat as the engine does.
  const outputPaths = new Set();
  // Symlinks and junctions this call made, by output path.
  const madeLinks = new Set();
  // Junctions this call made, by path in lower case. Windows reads their target back as
  // absolute, but the containment check needs it as it was given.
  const junctions = new Map();
  const fsSync = require("node:fs");
  const under = (relative) => path.join(root, ...relative.split("/"));
  // A path written again is listed once, as last written.
  const list = (file) => {
    written.delete(file);
    written.add(file);
  };
  // The next number "rename" tries for each target, so an archive repeating one name costs
  // linear time.
  const nextNumber = new Map();
  // Tries `target`, then numbered names, until `make(path)` does not fail with EEXIST.
  function claim(target, make) {
    for (let number = overwrite === "rename" ? nextNumber.get(target) ?? 0 : 0; ; number++) {
      const candidate = number === 0 ? target : numbered(target, number);
      try {
        make(candidate);
        nextNumber.set(target, number + 1);
        return candidate;
      } catch (error) {
        if (error.code !== "EEXIST") throw error;
        if (overwrite !== "rename") throw alreadyExists(candidate);
      }
    }
  }
  // Places something new at `target` under the overwrite policy, by calling `make(path)`,
  // which must fail with EEXIST when something is already there.
  function place(target, make) {
    if (overwrite === true) {
      fsSync.rmSync(target, { force: true });
      lateModes.delete(target);
      make(target);
      return target;
    }
    return claim(target, make);
  }
  function link(entry, target) {
    const { kind, target: to, directory } = entry.link;
    if (kind === "hardlink" || kind === "copy") {
      const source = created.get(to);
      if (source === undefined) {
        throw Object.assign(new Error(`${entry.path} links to ${to}, which was not extracted`),
          { code: "INVALID_ARCHIVE" });
      }
      // A repeat of the member it names: replacing that would lose the data.
      if (overwrite === true && sameEntry(source, target)) return target;
      if (kind === "copy") {
        return place(target, (file) => fsSync.copyFileSync(source, file, fsSync.constants.COPYFILE_EXCL));
      }
      if (fsSync.lstatSync(source).isSymbolicLink()) {
        return place(target, (file) => linkSymlink(source, file));
      }
      let linked;
      const placed = place(target, (file) => { linked = linkOrCopy(source, file); });
      // A copy standing in for the link still waits for the mode its source waits for.
      const late = linked ? undefined : lateModes.get(source);
      if (late !== undefined) lateModes.set(placed, late);
      return placed;
    }
    // A junction is a directory link; elsewhere than Windows it is made as a symlink.
    const type = process.platform === "win32" ? (kind === "junction" ? "junction" : directory ? "dir" : "file")
      : undefined;
    const placed = place(target, (file) => makeSymlink(to.split("/").join(path.sep), file, type));
    if (type === "junction") {
      junctions.set(placed.toLowerCase(), { given: to, absolute: fsSync.readlinkSync(placed) });
    }
    return placed;
  }
  // As unrar does, a link this call made gives way to a directory when a later member is
  // stored under it, so nothing is ever written through one.
  function replaceMadeLinks(relative, isDirectory) {
    if (madeLinks.size === 0) return;
    const parts = relative.split("/");
    for (let end = 1; end <= parts.length - (isDirectory ? 0 : 1); end++) {
      const above = parts.slice(0, end).join("/");
      if (!madeLinks.delete(above)) continue;
      const file = under(above);
      try {
        if (!fsSync.lstatSync(file).isSymbolicLink()) continue;
      } catch (error) {
        if (error.code === "ENOENT") continue;
        throw error;
      }
      // A directory link on Windows is removed as a directory.
      try { fsSync.unlinkSync(file); } catch { fsSync.rmdirSync(file); }
    }
  }
  // Makes the directories down to `directory`, refusing a symlink or junction on the way as
  // the core does, so a member is never written through one. Each is made alone: made with
  // its parents, one could land beyond a link put there meanwhile.
  function makeDirectories(entry, directory) {
    fsSync.mkdirSync(root, { recursive: true });
    let current = root;
    for (const part of path.relative(root, directory).split(path.sep).filter(Boolean)) {
      current = path.join(current, part);
      let found = fsSync.lstatSync(current, { throwIfNoEntry: false });
      if (found === undefined) {
        try {
          fsSync.mkdirSync(current);
          continue;
        } catch (error) {
          if (error.code !== "EEXIST") throw error;
          found = fsSync.lstatSync(current);
        }
      }
      if (found.isSymbolicLink()) {
        throw Object.assign(
          new Error(`while extracting entry '${entry.stored}': unsafe archive path crosses symlink`),
          { code: "UNSAFE_ENTRY_NAME" });
      }
      // Fails, as a file is in the way.
      if (!found.isDirectory()) fsSync.mkdirSync(directory, { recursive: true });
    }
  }
  function setTime(file, mtime) {
    if (!restoreTimes || mtime === undefined) return;
    // utimesSync takes a negative number for the current time, but not a Date before 1970.
    const time = mtime < 0 ? new Date(mtime * 1000) : mtime;
    whereAllowed(() => fsSync.utimesSync(file, time, time));
  }
  function publish(temporary, target) {
    if (overwrite === true) {
      fsSync.renameSync(temporary, target);
      return target;
    }
    const placed = claim(target, (candidate) => linkOrCopy(temporary, candidate));
    fsSync.unlinkSync(temporary);
    return placed;
  }
  return {
    deliver(entry, bytes) {
      const target = under(entry.path);
      const relative = path.relative(root, target);
      if (relative.startsWith("..") || path.isAbsolute(relative)) {
        throw Object.assign(new Error(`unsafe archive path: ${entry.path}`), { code: "UNSAFE_ENTRY_NAME" });
      }
      if (entry.skipped) {
        skipped.push({ name: entry.stored, target: entry.target });
        return;
      }
      // Flattened names repeat by design, and are refused as an existing file is.
      if (outputPaths.has(entry.path) && !flatten && !overwrite) {
        throw Object.assign(new Error("multiple archive entries map to the same output path"),
          { code: "INVALID_ARCHIVE" });
      }
      outputPaths.add(entry.path);
      replaceMadeLinks(entry.path, entry.isDirectory === true);
      const mode = modes ? entry.mode : undefined;
      if (entry.link) {
        makeDirectories(entry, path.dirname(target));
        const placed = link(entry, target);
        if (entry.link.kind === "symlink" || entry.link.kind === "junction") {
          madeLinks.add(path.relative(root, placed).split(path.sep).join("/"));
        }
        // A hard link shares its source's mode; a copy has its own.
        if (entry.link.kind === "copy" && mode !== undefined) {
          if (entry.modeEarly) {
            const descriptor = fsSync.openSync(placed, "r+");
            whereAllowed(() => fsSync.fchmodSync(descriptor, mode));
            fsSync.closeSync(descriptor);
          } else {
            lateModes.set(placed, mode);
          }
        }
        created.set(entry.stored, placed);
        list(placed);
        return;
      }
      if (entry.isDirectory) {
        makeDirectories(entry, target);
        directories.push([target, entry.mtime, mode]);
        return;
      }
      makeDirectories(entry, path.dirname(target));
      const temporary = temporaryBeside(target);
      try {
        const descriptor = fsSync.openSync(temporary, "wx");
        try {
          fsSync.writeFileSync(descriptor, bytes);
          if (mode !== undefined && entry.modeEarly) {
            whereAllowed(() => fsSync.fchmodSync(descriptor, mode));
          }
        } finally {
          fsSync.closeSync(descriptor);
        }
        setTime(temporary, entry.mtime);
        const placed = publish(temporary, target);
        lateModes.delete(placed);
        if (mode !== undefined && !entry.modeEarly) lateModes.set(placed, mode);
        created.set(entry.stored, placed);
        list(placed);
      } catch (error) {
        try { fsSync.unlinkSync(temporary); } catch {}
        throw error;
      }
    },
    // The engine's question for its containment check: the target of the link already at
    // this relative path, or undefined. With `stored`, of the one made for that stored path.
    readLink(relative, stored) {
      const file = stored ? created.get(relative) : under(relative);
      if (file === undefined) return undefined;
      try {
        if (!fsSync.lstatSync(file).isSymbolicLink()) return undefined;
        const target = fsSync.readlinkSync(file);
        const made = junctions.get(file.toLowerCase());
        if (made?.absolute === target) return made.given;
        const slashed = target.split(path.sep).join("/");
        // The engine has no drives and would take C: for a name, so it gets an absolute path.
        const rooted = process.platform === "win32" && path.win32.parse(target).root !== "";
        return rooted ? `/${slashed}` : slashed;
      } catch (error) {
        if (error.code === "ENOENT" || error.code === "ENOTDIR") return undefined;
        throw error;
      }
    },
    finish() {
      // The probe changes its parent's modified time, so it comes before times are set.
      let kept = 0o777;
      for (const [target, , mode] of directories) {
        if (mode === undefined) continue;
        try {
          kept = keptDirectoryBits(fsSync, target);
          break;
        } catch {}
      }
      const depth = (directory) => directory.split(path.sep).length;
      directories.sort(([left], [right]) => depth(right) - depth(left));
      for (const [target, mtime] of directories) setTime(target, mtime);
      for (const [file, mode] of lateModes) whereAllowed(() => fsSync.chmodSync(file, mode));
      for (const [target, , mode] of directories) {
        if (mode !== undefined) whereAllowed(() => fsSync.chmodSync(target, mode & kept));
      }
      return { written: [...written], skipped };
    },
    get written() { return [...written]; },
  };
}

// The next volume of a set, waited for while the main thread pulls it from the caller's
// iterator: the engine runs synchronously, so this blocks the worker until it arrives.
// `stopped` is polled while it waits, and the call ends with `cancelledError()` once it says so.
function nextVolume(feed, stopped = () => false, cancelledError) {
  if (feed === undefined) return undefined;
  const { receiveMessageOnPort } = require("node:worker_threads");
  const fsSync = require("node:fs");
  const pull = () => {
    Atomics.store(feed.flag, 0, 0);
    feed.port.postMessage("next");
    for (;;) {
      while (Atomics.wait(feed.flag, 0, 0, 50) === "timed-out") {
        if (stopped()) throw cancelledError();
      }
      const received = receiveMessageOnPort(feed.port);
      if (received !== undefined) {
        const reply = received.message;
        if (reply.error) throw new Error("volumes raised an exception");
        if (reply.done) return undefined;
        pull.paths.push(reply.path);
        return reply.path !== undefined ? new Uint8Array(fsSync.readFileSync(reply.path)) : reply.bytes;
      }
      // The reply is posted before the flag is set, but may not be readable yet.
      Atomics.wait(feed.flag, 0, 1, 5);
    }
  };
  // The file each volume pulled was read from, or undefined for bytes.
  pull.paths = [];
  return pull;
}

startWorker({
  onMessage(callback) { parentPort.on("message", callback); },
  post(message, transfers = []) { parentPort.postMessage(message, transfers); },
}, wasm, {
  readFile: async (file) => new Uint8Array(await fs.readFile(file)),
  // The engine waits for it. Undefined when no such file is there.
  readVolume(file) {
    const fsSync = require("node:fs");
    try {
      if (!fsSync.statSync(file).isFile()) return undefined;
    } catch {
      return undefined;
    }
    return new Uint8Array(fsSync.readFileSync(file));
  },
  baseName: (file) => path.basename(file),
  siblings: async (file) => fs.readdir(path.dirname(file)).catch(() => []),
  sibling: (file, name) => path.join(path.dirname(file), name),
  within: (directory, name) => path.join(directory, name),
  makeDirectory: (directory) => fs.mkdir(directory, { recursive: true }),
  async readPrefix(file, limit) {
    const handle = await fs.open(file, "r");
    try {
      const buffer = new Uint8Array(limit);
      const { bytesRead } = await handle.read(buffer, 0, limit, 0);
      return buffer.subarray(0, bytesRead);
    } finally {
      await handle.close();
    }
  },
  writeAtomic,
  refuseExisting,
  extractor,
  identify,
  setFolder,
  remove: (file) => fs.rm(file, { force: true }),
  nextVolume,
  posix: process.platform !== "win32",
  async writeVolumes(firstPath, parts, format, overwrite, password) {
    // Validate the whole set before publishing any volume.
    const paths = volumePaths(firstPath, parts.length, format);
    if (!overwrite) for (const file of paths) await refuseExisting(file);
    const directory = path.dirname(firstPath);
    const leftovers = overwrite
      ? wasm.leftoverVolumes(path.basename(firstPath), parts.length, format, password,
        ...await setFolder(directory))
      : [];
    await Promise.all(parts.map((part, index) => writeAtomic(paths[index], part, overwrite)));
    for (const name of leftovers) await fs.rm(path.join(directory, name), { force: true });
    return paths;
  },
});
