export * from "./base.js";
import type {
  MemberErrorOptions, OpenOptions, OperationOptions, ReadOptions, RarData, RarEntryOptions,
  RarInput, RarName, RarWriterOptions,
} from "./base.js";

export type NodeRarInput = RarInput | string | URL;
/** A set's later volumes, in order: what Python takes as `volumes=`. */
export type VolumeSource = Iterable<NodeRarInput> | AsyncIterable<NodeRarInput>;
export type NodePath = string | URL;

export class RarArchive {
  /** The path of any volume of a set opens the whole set, unless `start` says otherwise. */
  static open(input: NodeRarInput | readonly NodeRarInput[], options?: OpenOptions): Promise<RarArchive>;
  /**
   * Every member of the volumes there are, one split across volumes once. When a later volume
   * isn't there the list ends before it, as `missingVolume` tells. A member that goes on into it
   * is listed, with `isSplitAfter`, and fails with MISSING_VOLUME when read.
   */
  readonly entries: readonly import("./base.js").RarEntry[];
  /** Resolved source encoding for legacy names, or null when raw bytes are used. */
  readonly legacyNameEncoding: string | null;
  readonly family: import("./base.js").ArchiveFamily;
  readonly sfxOffset: number;
  readonly needsPassword: boolean;
  /** Whether the (first) archive opened is one volume of a set. */
  readonly isVolume: boolean;
  /** Its place in the set, counting the first as 0; undefined when its headers don't record it. */
  readonly volumeIndex?: number;
  /** Whether it starts its set; undefined when its headers can't tell. */
  readonly isFirstVolume?: boolean;
  /** How the set names its volume files. */
  readonly volumeNaming: "part" | "old";
  /** The files opened, when opened from paths, the set found from one volume's path included. */
  readonly volumePaths?: readonly string[];
  /**
   * The archive comment; undefined when there is none, or when it is encrypted or damaged and
   * can't be read, for which `readComment()` rejects with the reason.
   */
  readonly comment?: Uint8Array;
  /** Where the file ends early, in the first volume that does; undefined when none does. */
  readonly truncation?: import("./base.js").Truncation;
  /** The damaged headers `salvage` read past, in file order; always empty without it. */
  readonly headerDamage: readonly import("./base.js").HeaderDamage[];
  /** The split members `salvage` or `start: "here"` left out of a volume set, in archive order. */
  /**
   * The volume `entries` stops short of because it wasn't there on opening, counting the first one
   * read as 0. Undefined when the set is whole, or opened with `start: "only_this"`.
   *
   * RAR 1.3 to 2.0 volumes don't record that another follows, so there only a member that goes on
   * into it tells.
   */
  readonly missingVolume?: number;
  readonly incompleteMembers: readonly import("./base.js").IncompleteMember[];
  get(name: RarName): import("./base.js").RarEntry | undefined;
  getAll(name: RarName): readonly import("./base.js").RarEntry[];
  has(name: RarName): boolean;
  /** One session and shared output budgets; request order and duplicates are retained. */
  readMany(
    members: Iterable<import("./base.js").RarEntry | RarName>,
    options?: ReadOptions & MemberErrorOptions,
  ): Promise<Uint8Array[]>;
  /**
   * The archive comment, or undefined when there is none; rejects with the reason when it can't be
   * read. Only a RAR 1.5-4 comment's checksum is checked, so a damaged RAR 5 one can come back
   * altered.
   */
  readComment(options?: ReadOptions): Promise<Uint8Array | undefined>;
  /**
   * `volumes` gives the set's later parts, paths or bytes, pulled one at a time as the
   * engine reaches them, so a set can be checked while it is still arriving; not on an
   * archive opened with `salvage`, which reads the volumes it was opened with.
   * The archive comment isn't tested.
   */
  test(options?: ReadOptions & MemberErrorOptions & { volumes?: VolumeSource }): Promise<void>;
  /**
   * Extracts entries under `directory` in one pass and returns the files written. Each is
   * written only once verified. `overwrite` is false (refuse an existing file), true, or
   * "rename" (write beside it as name(N).ext); a symlink there is replaced itself, never
   * followed. Members that repeat a name are refused, the
   * last kept, or numbered the same way; `flatten` drops stored directories;
   * `restoreTimes` (default true) sets modification times. `restoreModes` (default true)
   * sets the Unix modes the archive records, a directory's less the umask, and 0o444 on a
   * DOS read-only file; off Windows only. A time or mode the file system refuses is left as
   * it is. Links are written too, as `symlinks` says, after
   * unrar's -ol, -ola and -ol-: "inside" (the default) skips one that could lead outside
   * `directory` with an `UnsafeLinkWarning` process warning, and a hard link to a symlink
   * that could from where the hard link is; "all" makes every one as
   * stored; "skip" leaves symlinks and junctions out, without a warning, and a hard link or
   * copy to one fails as its own member. Nothing is written through a link: a later member stored under one this
   * call made replaces it with a directory, and one stored under a link that was there before
   * is refused with `UNSAFE_ENTRY_NAME`.
   * Unlike Python by default, or `rars x --mark-of-the-web zone`, it doesn't mark the files
   * with the archive's Mark of the Web on Windows or its quarantine on macOS.
   * `volumes` gives the set's later parts as they arrive, as for `test()`.
   *
   * `onMemberError` carries on past members that fail and writes none of their output. It is
   * also given a member whose name the file system refuses, as one that is too long. It can't
   * be combined with `members`.
   * `keepBroken`, on an archive opened with `salvage` and with `onMemberError`, keeps each
   * failed member's file under its own name, holding what was delivered for it, unless it
   * failed on its password.
   *
   * When it stops early, on an error, its `signal` aborting, or a callback throwing, what it
   * throws, the `AbortError` or the callback's own exception included, carries `written`: the
   * files and links left on disk, listed as they would have been returned. Removing them
   * removes everything it wrote. An abort takes effect at the next mebibyte decoded, member
   * written or volume waited for.
   */
  extractAll(directory: NodePath, options?: ReadOptions & MemberErrorOptions & {
    keepBroken?: boolean;
    volumes?: VolumeSource;
    members?: Iterable<import("./base.js").RarEntry | RarName>;
    overwrite?: boolean | "rename";
    flatten?: boolean;
    restoreTimes?: boolean;
    restoreModes?: boolean;
    symlinks?: "inside" | "all" | "skip";
  }): Promise<readonly string[]>;
  close(): void;
}

export class RarWriter {
  constructor(options?: RarWriterOptions);
  /**
   * Every member of `archive`, a volume set included, to edit and write again. `preserve`
   * (default true) keeps the source's format, settings and encryption; `false` writes RAR 5
   * at level 3. Data is decoded and verified when written, `maxStagedBytes` at most at once.
   * With `preserve`, the files of a single non-solid archive keep their packed data instead.
   */
  static fromArchive(archive: RarArchive, options?: ReadOptions & { preserve?: boolean; maxStagedBytes?: number }): Promise<RarWriter>;
  readonly names: readonly RarName[];
  add(name: RarName, data: RarData, options?: RarEntryOptions): this;
  addFile(name: RarName, path: NodePath, options?: RarEntryOptions): this;
  /** An explicit, possibly empty directory. */
  addDirectory(name: RarName, options?: RarEntryOptions): this;
  /** A Unix symbolic link to `target`, stored as given and never followed. */
  addSymlink(name: RarName, target: string | Uint8Array, options?: RarEntryOptions & { targetIsDirectory?: boolean }): this;
  remove(name: RarName): this;
  rename(from: RarName, to: RarName): this;
  bytes(options?: OperationOptions): Promise<Uint8Array>;
  volumes(options?: OperationOptions): Promise<readonly Uint8Array[]>;
  /**
   * Writes the archive, or with `volumeSize` every part of the set, and returns the paths
   * written. An existing file is refused unless `overwrite: true`; a set checks every part
   * before writing any. With `overwrite: true`, the volumes a longer set there had past the
   * new ones are removed too, once their headers, opened with this writer's password, show
   * they follow on from the ones replaced; any other file that would be read as part of the
   * new set refuses it, before anything is written.
   */
  writeTo(path: NodePath, options?: OperationOptions & { overwrite?: boolean }): Promise<readonly string[]>;
  close(): void;
}

/** Tries candidates in order against one volume, stopping at the first proved correct. */
export function checkPassword(
  input: NodeRarInput,
  candidates: Iterable<string | Uint8Array>,
  options?: Omit<OpenOptions, "start"> & { allowTruncated?: boolean },
): Promise<import("./base.js").PasswordCheck<RarArchive>>;
/** Whether the input starts with a RAR signature; an unreadable path is not RAR. */
export function isRarFile(input: NodeRarInput): Promise<boolean>;
/** Whether a RAR archive starts in the input, at its start or behind a self-extractor stub. */
export function isRarFileSfx(input: NodeRarInput): Promise<boolean>;
/**
 * With `output`, the repaired archive is written there and `data` is undefined; an
 * existing file is refused unless `overwrite: true`.
 */
export function repair(
  input: NodeRarInput,
  options?: OperationOptions & { output?: NodePath; overwrite?: boolean },
): Promise<import("./base.js").RepairResult>;
/**
 * Rebuilds the missing and damaged volumes of a set from its recovery volumes (`.rev`
 * files), RAR 3 or RAR 5. `inputs` are the set's files in any order, volumes and recovery
 * volumes alike, all held in memory. A recovery volume too damaged to use is left out, and
 * named in the error when too much is missing without it.
 *
 * A path or a `File`'s name tells where a RAR 3 volume belongs; without one its headers are
 * asked, unless they are encrypted. RAR 3 recovery volumes named like `set_4_2_1.rev` can't
 * be used without their name. RAR 5 volumes are recognised by checksum.
 *
 * With `output`, a directory made if need be, the volumes are written there under their
 * `name` and `data` is undefined; an existing file is refused, before anything is written,
 * unless `overwrite: true`, which also removes the volumes a longer set there had past them,
 * as `writeTo()` does, and those of `inputs` given as paths that the new ones replace under
 * another case of their names.
 */
export function repairVolumes(
  inputs: readonly NodeRarInput[],
  options?: Omit<OperationOptions, "password"> & { output?: NodePath; overwrite?: boolean },
): Promise<import("./base.js").VolumeRepairResult>;
