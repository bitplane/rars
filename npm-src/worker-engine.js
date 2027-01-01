function codedError(code, message) {
  return Object.assign(new Error(message), { code });
}

function errorRecord(error) {
  const record = errorFields(error);
  // What an extraction that stopped left on disk.
  if (Array.isArray(error?.written)) record.written = error.written;
  return record;
}

function errorFields(error) {
  const message = error?.message ?? String(error);
  // Native Node filesystem errors carry errno/syscall. Keep the public category
  // consistent with WASM I/O errors and retain the platform-specific cause.
  if (typeof error?.errno === "number" && typeof error?.syscall === "string") {
    return { code: "IO", message, details: {
      systemCode: error.code, errno: error.errno, syscall: error.syscall,
      ...(error.path === undefined ? {} : { path: error.path }),
    } };
  }
  if (typeof error?.code === "string") {
    return { code: error.code, message, ...(error.details === undefined ? {} : { details: error.details }) };
  }
  if (error instanceof TypeError || error instanceof RangeError) {
    return { code: "INVALID_OPTION", message };
  }
  return { code: "INTERNAL", message };
}

async function sourceBytes(source, platform) {
  if (source?.kind === "path") return platform.readFile(source.path);
  if (typeof Blob !== "undefined" && source instanceof Blob) {
    return new Uint8Array(await source.arrayBuffer());
  }
  if (source instanceof Uint8Array) return source;
  if (ArrayBuffer.isView(source)) {
    return new Uint8Array(source.buffer, source.byteOffset, source.byteLength);
  }
  if (source instanceof ArrayBuffer) return new Uint8Array(source);
  throw new TypeError("unsupported binary source");
}

// The first `limit` bytes, read no further than that.
async function sourcePrefix(source, platform, limit) {
  if (source?.kind === "path") return platform.readPrefix(source.path, limit);
  if (typeof Blob !== "undefined" && source instanceof Blob) {
    return new Uint8Array(await source.slice(0, limit).arrayBuffer());
  }
  return (await sourceBytes(source, platform)).subarray(0, limit);
}

function metadata(archive, password, options) {
  const entries = archive.entries().map((info, index) => {
    if (!Number.isSafeInteger(info.size) || !Number.isSafeInteger(info.packedSize)) {
      throw codedError("RESOURCE_LIMIT", `entry ${index} is too large for exact JavaScript number metadata`);
    }
    const entry = {
      index,
      name: info.name,
      nameBytes: info.nameBytes,
      size: info.size,
      compressedSize: info.packedSize,
      mtime: info.mtime === undefined ? undefined : info.mtime * 1000,
      atime: info.atime === undefined ? undefined : info.atime * 1000,
      birthtime: info.birthtime === undefined ? undefined : info.birthtime * 1000,
      crc32: info.crc,
      hostOs: info.hostOs,
      fileAttr: info.fileAttr,
      isDirectory: info.isDirectory,
      isEncrypted: info.isEncrypted,
      isStored: info.isStored,
      isSolid: info.isSolid,
      isSplitBefore: info.isSplitBefore,
      isSplitAfter: info.isSplitAfter,
      volumeIndex: info.volumeIndex,
      isLink: info.isLink,
    };
    info.free();
    return entry;
  });
  // The members can be read without the comment, and readComment() throws the reason. The
  // caller's own limits still apply to opening.
  let comment;
  try {
    comment = archive.readComment(password, options);
  } catch (error) {
    if (error?.code === "RESOURCE_LIMIT") throw error;
  }
  return {
    entries,
    missingVolume: archive.missingVolume,
    family: archive.family,
    sfxOffset: archive.sfxOffset,
    needsPassword: archive.needsPassword,
    isVolume: archive.isVolume,
    volumeIndex: archive.volumeIndex,
    isFirstVolume: archive.isFirstVolume,
    volumeNaming: archive.volumeNaming,
    legacyNameEncoding: archive.legacyNameEncoding ?? null,
    comment,
    truncation: archive.truncation(),
    headerDamage: archive.headerDamage(),
    incompleteMembers: archive.incompleteMembers(),
  };
}

async function openPath(wasm, file, password, platform, options) {
  return new wasm.RarFile(await platform.readFile(file), password, options, platform.baseName(file));
}

// The archive at `source`, or the first of its set where that and every volume between
// them are beside it.
async function openFirstVolume(wasm, source, password, platform, options) {
  const archive = await openPath(wasm, source.path, password, platform, options);
  let first;
  try {
    if (archive.startsLate && options.start !== "here") {
      first = await firstVolume(wasm, archive, source, password, platform, options);
    }
  } catch (error) {
    archive.free();
    throw error;
  }
  if (first === undefined) return { archive, source };
  archive.free();
  return first;
}

async function firstVolume(wasm, archive, source, password, platform, options) {
  const name = archive.firstVolumeName(platform.baseName(source.path), await platform.siblings(source.path));
  if (name === undefined) return undefined;
  const file = platform.sibling(source.path, name);
  // A self-extracting first volume shares its extension with other programs.
  if (!/\.rar$/i.test(name)
      && !wasm.isRarFileSfx(await platform.readPrefix(file, wasm.sfxProbeBytes()))) return undefined;
  let first;
  try {
    first = await openPath(wasm, file, password, platform, options);
  } catch (error) {
    // The caller named another file.
    if (typeof error?.code === "string" && error.syscall === undefined) {
      error.message += `: ${file}`;
      error.details = { ...error.details, path: file };
    }
    throw error;
  }
  // A file of another set may have the name.
  if (first.isVolume && first.isFirstVolume !== false && first.family === archive.family) {
    return { archive: first, source: { kind: "path", path: file } };
  }
  first.free();
  return undefined;
}

// A set opened from the path of any of its volumes finds the later ones by the names the
// core gives them, as Python and the CLI do, until one isn't there, which it returns as
// `notFound` so a missing volume can be named. `sources` is given the files found.
async function openSet(wasm, sources, password, platform, options) {
  const { archive: first, source } = await openFirstVolume(wasm, sources[0], password, platform, options);
  sources[0] = source;
  if (!first.isVolume) return { archive: first };
  let notFound;
  try {
    const archive = first.withVolumes((index) => {
      const name = first.volumeName(index);
      if (name === undefined) return undefined;
      const file = platform.sibling(source.path, name);
      const volume = platform.readVolume(file);
      if (volume === undefined) notFound = { index, path: file };
      else sources[index] = { kind: "path", path: file };
      return volume;
    });
    return { archive, notFound };
  } finally {
    first.free();
  }
}

// The file of the volume an error names, as Python's errors carry it. A set opened by
// path names the volume it looked for and didn't find in the message too, as Python's
// MissingVolume has it.
function nameVolume(error, notFound, files) {
  const index = error?.details?.volumeIndex;
  if (index === undefined) return error;
  if (error.code === "MISSING_VOLUME") {
    if (notFound === undefined || index !== notFound.index) return error;
    error.message += `: ${notFound.path}`;
    error.details.path = notFound.path;
  } else if (files[index] !== undefined) {
    error.details.path = files[index];
  }
  return error;
}

async function openArchive(wasm, sources, password, platform, options) {
  const volumes = [];
  for (const source of sources) volumes.push(await sourceBytes(source, platform));
  const name = sources[0]?.kind === "path" ? platform.baseName(sources[0].path) : undefined;
  return volumes.length === 1
    ? new wasm.RarFile(volumes[0], password, options, name)
    : wasm.RarFile.openVolumes(volumes, password, options, name);
}

// The builder that writes `rewrite`'s archive again, from its sources.
async function rewriteBuilder(wasm, rewrite, platform) {
  const archive = await openArchive(wasm, rewrite.sources, rewrite.password, platform, rewrite.readOptions);
  try {
    return wasm.RarBuilder.fromArchive(archive, rewrite.preserve, rewrite.password,
      rewrite.readOptions, rewrite.maxStagedBytes);
  } finally {
    archive.free();
  }
}

const sameBytes = (left, right) =>
  left.length === right.length && left.every((value, index) => value === right[index]);

async function build(wasm, payload, platform, volumes, report) {
  const options = payload.writerOptions;
  const builder = payload.rewrite ? await rewriteBuilder(wasm, payload.rewrite, platform) : new wasm.RarBuilder({
    format: options.version,
    compression: options.level,
    store: options.level === 0,
    solid: options.solid,
    password: options.password,
    encryptHeaders: options.encryptHeaders,
    blake2sp: options.blake2sp,
    comment: options.comment,
    recoveryPercent: options.recoveryPercent,
    memoryLimit: options.memoryLimit,
    volumeSize: options.volumeSize,
  });
  try {
    const bytes = (value) => typeof value === "string" ? new TextEncoder().encode(value) : value;
    if (payload.rewrite) {
      // The archive's own members keep their ids through the writer's edits.
      const kept = new Map(payload.entries.filter((entry) => entry.kind === "archived")
        .map((entry) => [entry.id, entry]));
      for (const id of builder.memberIds()) {
        const entry = kept.get(id);
        if (entry === undefined) builder.removeId(id);
        else if (!sameBytes(bytes(entry.name), entry.stored)) builder.renameId(id, bytes(entry.name));
      }
    }
    for (const entry of payload.entries) {
      if (entry.kind === "archived") continue;
      const entryOptions = { ...entry.options };
      if (entry.kind === "directory") {
        builder.addDirectory(bytes(entry.name), entryOptions);
        continue;
      }
      if (entry.kind === "symlink") {
        builder.addSymlink(bytes(entry.name), bytes(entry.target), entryOptions);
        continue;
      }
      const data = entry.data?.kind === "file"
        ? await platform.readFile(entry.data.path)
        : typeof entry.data === "string"
          ? new TextEncoder().encode(entry.data)
          : await sourceBytes(entry.data, platform);
      if (typeof entry.name === "string") builder.addBytes(entry.name, data, entryOptions);
      else builder.addBytesRaw(entry.name, data, entryOptions);
    }
    return volumes ? builder.toVolumes(report) : builder.toBytes(report);
  } finally {
    builder.free();
  }
}

// The phase names Python's ProgressPhase uses, plus repairing, which Python reports none for.
const PHASES = {
  open: "reading", read: "reading", readMany: "reading", readComment: "reading",
  readMemberComment: "reading", readLink: "reading", extract: "extracting",
  test: "testing", build: "compressing", buildVolumes: "compressing", writeTo: "compressing",
  repair: "repairing", repairVolumes: "repairing", probe: "reading", checkPassword: "testing", rewritePlan: "reading",
};

// These count what a solid archive has decoded for the entries asked for, and a test or an
// extraction returns no bytes, so the engine's own count is how far they got.
const COUNTED = ["read", "readMany", "test", "extract"];

// Bytes the call produced, where its result is bytes.
function producedBytes(result) {
  if (result instanceof Uint8Array) return result.length;
  if (Array.isArray(result) && result.every((part) => part instanceof Uint8Array)) {
    return result.reduce((sum, part) => sum + part.length, 0);
  }
  if (result?.data instanceof Uint8Array) return result.data.length;
  if (result?.volumes) return result.volumes.reduce((sum, volume) => sum + (volume.data?.length ?? 0), 0);
  return 0;
}

async function repairVolumes(wasm, { sources, names, output, overwrite }, platform) {
  const repair = new wasm.VolumeRepair();
  try {
    for (const [index, source] of sources.entries()) {
      const file = source?.kind === "path" ? source.path : names[index];
      const name = source?.kind === "path" ? platform.baseName(file) : file;
      const bytes = await sourceBytes(source, platform);
      try {
        repair.add(name, bytes);
      } catch (error) {
        if (file !== undefined && typeof error?.message === "string") error.message += `: ${file}`;
        throw error;
      }
    }
    const damagedRecovery = Array.from(repair.damagedRecovery());
    if (output === undefined) return { volumes: repair.repair(), damagedRecovery };
    // An existing file is refused before the work, not after it.
    const paths = repair.names().map((name) => platform.within(output, name));
    if (!overwrite) for (const file of paths) await platform.refuseExisting(file);
    const given = sources.filter((source) => source?.kind === "path")
      .map((source) => platform.identify(source.path)).filter((file) => file !== undefined);
    const leftovers = overwrite ? repair.leftovers(given, ...await platform.setFolder(output)) : [];
    const volumes = repair.repair();
    await platform.makeDirectory(output);
    for (const [index, volume] of volumes.entries()) {
      await platform.writeAtomic(paths[index], volume.data, overwrite);
      volume.data = undefined;
    }
    for (const name of leftovers) await platform.remove(platform.within(output, name));
    return { volumes, damagedRecovery };
  } finally {
    repair.free();
  }
}

export function startWorker(port, wasm, platform) {
  port.onMessage(async (message) => {
    const { id, operation, payload } = message;
    // Set by the client to stop the call where it can report what it wrote.
    const stop = payload?.stop;
    const stopped = () => stop !== undefined && Atomics.load(stop, 0) !== 0;
    const cancelledError = () => Object.assign(new Error("operation cancelled"), { code: "CANCELLED" });
    // The engine calls this while it works, a mebibyte or a stage at a time. What it
    // throws stops a read at the bytes it counts next.
    let counted;
    const report = message.progress || stop !== undefined
      ? (phase, completed, total) => {
        if (COUNTED.includes(operation)) counted = completed;
        if (message.progress) port.post({ id, progress: { operation, phase, completed, total } });
        if (stopped()) throw cancelledError();
      }
      : undefined;
    // A member that fails is posted as it happens, and the engine carries on past it;
    // the client gives it to the caller's onMemberError. A callback can't cross the
    // worker boundary, so the engine never waits for one.
    const memberError = message.memberErrors
      ? (error) => port.post({ id, memberError: { ...errorRecord(error), member: error.member } })
      : undefined;
    // Volumes as they arrive come from the caller, not from where the set was opened.
    let notFound = payload?.volumeFeed === undefined ? payload?.volumeNotFound : undefined;
    const nextVolume = platform.nextVolume?.(payload?.volumeFeed, stopped, cancelledError);
    // The engine asks for each in turn, and again for one that it couldn't read.
    let last = {};
    const laterVolume = nextVolume && ((index) => {
      if (index !== last.index) last = { index, volume: nextVolume() };
      return last.volume;
    });
    // The file each volume was read from, by index, where there was one.
    const files = () => [...(payload?.sources ?? []).map((source) => source?.kind === "path" ? source.path : undefined),
      ...(nextVolume?.paths ?? [])];
    try {
      const phase = PHASES[operation];
      // The engine reports nothing while it runs, so the total is unknown until it ends.
      port.post({ id, progress: { operation, phase, completed: 0 } });
      let result;
      if (operation === "open" || operation === "read" || operation === "readMany"
          || operation === "test" || operation === "readComment" || operation === "readMemberComment"
          || operation === "extract" || operation === "readLink") {
        let archive;
        if (operation === "open" && payload.readOptions.start !== "only_this"
            && payload.sources.length === 1 && payload.sources[0]?.kind === "path") {
          ({ archive, notFound } = await openSet(
            wasm, payload.sources, payload.password, platform, payload.readOptions));
        } else {
          archive = await openArchive(wasm, payload.sources, payload.password, platform, payload.readOptions);
        }
        try {
          switch (operation) {
            case "open":
              result = { ...metadata(archive, payload.password, payload.readOptions),
                sources: payload.sources, volumeNotFound: notFound };
              break;
            case "read":
              result = archive.readAt(payload.index, payload.password, payload.readOptions, report, memberError);
              break;
            case "readMany":
              result = archive.readMany(payload.indices, payload.password, payload.readOptions, report, memberError);
              break;
            case "test":
              archive.test(payload.password, payload.readOptions, report, laterVolume, memberError);
              break;
            case "readComment": result = archive.readComment(payload.password, payload.readOptions); break;
            case "readMemberComment": result = archive.readMemberComment(payload.index, payload.password, payload.readOptions); break;
            case "readLink": result = archive.readLink(payload.index, payload.password, payload.readOptions); break;
            case "extract": {
              const output = platform.extractor(payload.directory, payload);
              const deliver = (entry, bytes) => {
                if (stopped()) throw cancelledError();
                output.deliver(entry, bytes);
              };
              try {
                archive.extractEach(payload.indices, payload.password, payload.readOptions,
                  payload.flatten, platform.posix, payload.symlinks ?? "inside", deliver, output.readLink,
                  laterVolume, report, memberError,
                  payload.keepBroken ?? false);
              } catch (error) {
                // What verified stays, its times and modes set; the caller is told what it is.
                try { output.finish(); } catch {}
                throw Object.assign(typeof error === "object" && error !== null ? error : new Error(String(error)),
                  { written: output.written });
              }
              result = output.finish();
              break;
            }
          }
        } finally {
          archive.free();
        }
      } else if (operation === "checkPassword") {
        const bytes = await sourceBytes(payload.sources[0], platform);
        result = wasm.checkPassword(bytes, payload.candidates, payload.readOptions, payload.allowTruncated);
      } else if (operation === "probe") {
        // Only the signature at offset 0, or an archive start within the SFX scan; a
        // source that can't be read is not RAR, as Python's is_rarfile has it.
        const limit = payload.sfx ? wasm.sfxProbeBytes() : 8;
        let prefix;
        try {
          prefix = await sourcePrefix(payload.sources[0], platform, limit);
        } catch (error) {
          if (typeof error?.errno !== "number") throw error;
        }
        result = prefix !== undefined
          && (payload.sfx ? wasm.isRarFileSfx(prefix) : wasm.isRarFile(prefix));
      } else if (operation === "repair") {
        // An existing output is refused before the work, not after it.
        if (payload.output !== undefined && !payload.overwrite) {
          await platform.refuseExisting(payload.output);
        }
        const bytes = await sourceBytes(payload.sources[0], platform);
        const detailed = wasm.repairDetailed(bytes, payload.password);
        const report = detailed.report;
        try {
          result = { data: detailed.data, report: {
            changed: report.changed,
            dataRepaired: report.dataRepaired,
            recoveryRecordRebuilt: report.recoveryRecordRebuilt,
            endRecordRebuilt: report.endRecordRebuilt,
            availableRecoveryShards: report.availableRecoveryShards,
            expectedRecoveryShards: report.expectedRecoveryShards,
          } };
        } finally {
          report.free();
          detailed.free();
        }
        if (payload.output !== undefined) {
          await platform.writeAtomic(payload.output, result.data, payload.overwrite);
          result.data = undefined;
        }
      } else if (operation === "repairVolumes") {
        result = await repairVolumes(wasm, payload, platform);
      } else if (operation === "rewritePlan") {
        const builder = await rewriteBuilder(wasm, payload.rewrite, platform);
        try {
          result = { names: builder.rawNames(), ids: Array.from(builder.memberIds()) };
        } finally {
          builder.free();
        }
      } else if (operation === "build") {
        result = await build(wasm, payload, platform, false, report);
      } else if (operation === "buildVolumes") {
        result = await build(wasm, payload, platform, true, report);
      } else if (operation === "writeTo") {
        if (payload.writerOptions.volumeSize === undefined) {
          const bytes = await build(wasm, payload, platform, false, report);
          await platform.writeAtomic(payload.path, bytes, payload.overwrite);
          result = [payload.path];
        } else {
          const parts = await build(wasm, payload, platform, true, report);
          result = await platform.writeVolumes(payload.path, parts, payload.writerOptions.version, payload.overwrite,
            payload.writerOptions.password);
        }
      } else {
        throw new Error(`unknown worker operation: ${operation}`);
      }
      const produced = counted ?? producedBytes(result);
      port.post({ id, progress: { operation, phase, completed: produced, total: produced } });
      const transfers = [];
      if (result instanceof Uint8Array) transfers.push(result.buffer);
      else if (Array.isArray(result)) {
        for (const value of result) if (value instanceof Uint8Array) transfers.push(value.buffer);
      } else if (result?.volumes) {
        for (const { data } of result.volumes) if (data) transfers.push(data.buffer);
      }
      port.post({ id, result }, transfers);
    } catch (error) {
      port.post({ id, error: errorRecord(nameVolume(error, notFound, files())) });
    }
  });
}
