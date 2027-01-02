import os
from collections.abc import Callable, Iterable, Iterator
from enum import Enum
from pathlib import Path
from types import TracebackType
from typing import IO, Literal, Protocol, final

from typing_extensions import Buffer, Self, TypeAlias

__all__ = [
    "RarFile",
    "RarInfo",
    "RarBuilder",
    "ProgressEvent",
    "CancellationToken",
    "ReadOptions",
    "ArchiveVersion",
    "ArchiveFamily",
    "VolumeNaming",
    "AttributeKind",
    "ProgressPhase",
    "WriterResources",
    "RepairReport",
    "RepairResult",
    "RepairedVolume",
    "VolumeRepairResult",
    "PasswordCheck",
    "Truncation",
    "TruncatedBlock",
    "IncompleteMember",
    "MissingPart",
    "HeaderDamage",
    "HeaderDamageKind",
    "Symlinks",
    "VolumeStart",
    "VolumeRepairState",
    "MappedExtraction",
    "MappedVolume",
    "MappedEvent",
    "MappedEventKind",
    "MappedStop",
    "MappedStopKind",
    "LeftOutKind",
    "MappedStatus",
    "MappedMemberStatus",
    "MappedRestStatus",
    "MappedMemberState",
    "MappedSetState",
    "MemberFailureKind",
    "check_password",
    "is_rarfile",
    "is_rarfile_sfx",
    "repair",
    "repair_volumes",
    "Error",
    "BadRarFile",
    "BadPassword",
    "PasswordRequired",
    "MissingVolume",
    "VolumeOrderError",
    "ChecksumError",
    "MemberCutShort",
    "MemberRanPastDeclaredSize",
    "UnsupportedRarFeature",
    "NotRarFile",
    "UnsafeArchivePath",
    "LimitExceeded",
    "MappedWriteError",
    "UnsafeLinkWarning",
    "Cancelled",
]

class _BinaryReader(Protocol):
    def read(self, size: int = ..., /) -> bytes: ...

_StrPath: TypeAlias = str | os.PathLike[str]
_Source: TypeAlias = Buffer | _StrPath | _BinaryReader
_Password: TypeAlias = str | bytes
_Member: TypeAlias = RarInfo | str | bytes
_NewName: TypeAlias = str | bytes
_Overwrite: TypeAlias = bool | Literal["rename"]
_Symlinks: TypeAlias = Symlinks | Literal["inside", "all", "skip"]
_VolumeStart: TypeAlias = VolumeStart | Literal["set", "here", "only_this"]
_MarkOfTheWeb: TypeAlias = Literal["off", "zone", "everything"]
_Progress: TypeAlias = Callable[[ProgressEvent], object]
_MemberErrorHandler: TypeAlias = Callable[[Exception], object]

class ArchiveVersion(str, Enum):
    def __new__(cls, value: str) -> Self: ...
    RAR13 = "rar13"
    RAR14 = "rar14"
    RAR15 = "rar15"
    RAR20 = "rar20"
    RAR29 = "rar29"
    RAR30 = "rar30"
    RAR40 = "rar40"
    RAR50 = "rar50"
    RAR70 = "rar70"

class ArchiveFamily(str, Enum):
    def __new__(cls, value: str) -> Self: ...
    RAR13 = "rar13"
    RAR15_40 = "rar15_40"
    RAR50_PLUS = "rar50_plus"
    UNKNOWN = "unknown"

class VolumeNaming(str, Enum):
    def __new__(cls, value: str) -> Self: ...
    PART = "part"
    OLD = "old"

class AttributeKind(str, Enum):
    def __new__(cls, value: str) -> Self: ...
    DOS = "dos"
    UNIX = "unix"
    UNKNOWN = "unknown"

class ProgressPhase(str, Enum):
    def __new__(cls, value: str) -> Self: ...
    READING = "reading"
    EXTRACTING = "extracting"
    TESTING = "testing"
    STAGING = "staging"
    COMPRESSING = "compressing"
    PROTECTING = "protecting"
    """Adding a recovery record."""
    WRITING = "writing"

class TruncatedBlock(str, Enum):
    def __new__(cls, value: str) -> Self: ...
    MEMBER = "member"
    RECOVERY_RECORD = "recovery_record"
    SERVICE = "service"
    COMMENT = "comment"
    END = "end"
    UNKNOWN = "unknown"

class MissingPart(str, Enum):
    def __new__(cls, value: str) -> Self: ...
    START = "start"
    END = "end"
    BOTH = "both"

class HeaderDamageKind(str, Enum):
    def __new__(cls, value: str) -> Self: ...
    CHECKSUM = "checksum"
    """The header fails its checksum and was read as stored, so any field may be wrong."""
    DROPPED_RECORD = "dropped_record"
    """A malformed optional record was dropped and the rest of the header kept."""
    UNREADABLE = "unreadable"
    """The header doesn't parse; its member, or every member after it, is lost."""
    RESYNCED = "resynced"
    """The header doesn't parse; reading resumed at the next one found, and what is between is lost
    unless a `QUICK_OPEN_COPY` gives it."""
    QUICK_OPEN_COPY = "quick_open_copy"
    """The member's own header is lost; it was read from its copy in the RAR 5 quick-open block."""
    UNKNOWN = "unknown"
    """Damage this version has no name for; `str()` of the `HeaderDamage` describes it."""

class Symlinks(str, Enum):
    """Which symlinks and junctions `extract` and `extractall` make, as unrar's `-ol` switches do."""
    def __new__(cls, value: str) -> Self: ...
    INSIDE = "inside"
    """Those whose target stays inside the output directory; the rest warn `UnsafeLinkWarning`."""
    ALL = "all"
    """Every one as stored; nothing is written through one, a later member replaces it with a directory."""
    SKIP = "skip"
    """None, without a warning."""

class VolumeStart(str, Enum):
    """Which of a set's volumes `RarFile` reads when it is opened from one of them."""
    def __new__(cls, value: str) -> Self: ...
    SET = "set"
    """The whole set. A later volume goes back to the first, if that and every volume between are
    beside it. Otherwise the set starts at the volume given, and a member that began before it
    raises `MissingVolume`."""
    HERE = "here"
    """From the volume given on, even when earlier ones are there. A member that began before it is
    left out, and listed in `incomplete_members`."""
    ONLY_THIS = "only_this"
    """Only the file given, so `volumes=` is refused. A member it holds part of is listed, and
    raises `MissingVolume` when read."""

class VolumeRepairState(str, Enum):
    """What `repair_volumes` did about one volume."""
    def __new__(cls, value: str) -> Self: ...
    REBUILT = "rebuilt"
    """It was missing or damaged, and is built from the others."""
    INTACT = "intact"
    """It is the one given, and passed a check."""
    UNCHECKED = "unchecked"
    """It is the one given, and nothing in the set can verify it; RAR 3 only."""

class MappedEventKind(str, Enum):
    def __new__(cls, value: str) -> Self: ...
    MEMBER_VERIFIED = "member_verified"
    """Its checksum passed and its output is at `path`."""
    MEMBER_FAILED = "member_failed"
    """Its output stays staged, for a repair to write into; `failure` says why.
    Once repaired it is verified by the next `events()`, `status()` or `finish()`."""
    STOPPED = "stopped"
    """The set stopped being mapped; bytes past `stop` are held for `extract_rest()`."""
    RESUMED = "resumed"
    """A damaged header was written again and passes, so mapping carries on."""

class MemberFailureKind(str, Enum):
    def __new__(cls, value: str) -> Self: ...
    CHECKSUM = "checksum"
    PART_CHECKSUM = "part_checksum"
    """The part in the event's `volume` fails the CRC32 its header records."""
    PASSWORD = "password"
    """It is encrypted and the extraction has no password for it, or one its check value
    refuses. Its data stays in the journals, for a restart with the password."""
    OUTPUT = "output"
    """Its output could not be put in place; `message` says why."""
    UNKNOWN = "unknown"

class MappedMemberState(str, Enum):
    def __new__(cls, value: str) -> Self: ...
    WRITING = "writing"
    VERIFIED = "verified"
    FAILED = "failed"

class MappedSetState(str, Enum):
    """What a mapped extraction's volume set needs from its caller next. Of several, the first
    listed here."""
    def __new__(cls, value: str) -> Self: ...
    COMPLETE = "complete"
    """Every member is in place and nothing more is needed."""
    NEEDS_PASSWORD = "needs_password"
    """The headers or a member need a password that was not given, or another than the one
    that was, for an extraction opened again with it. RAR 2.9 to 4.x often can't tell a wrong
    one from damage."""
    NEEDS_REPAIR = "needs_repair"
    """A header or a member is damaged, or something never arrived before `finish()`. Writing
    the right bytes again carries the set on, wherever they come from."""
    STOPPED = "stopped"
    """It stopped at a member that can't be mapped. That one and those after it are for
    `extract_rest()`, and this is the state until that returns."""
    WAITING = "waiting"
    """More is still to arrive or to be done."""
    FAILED = "failed"
    """Nothing written to it can complete the set, as an output could not be put in place or a
    header is invalid. `events()` and `stop` say which."""
    UNKNOWN = "unknown"

class MappedStopKind(str, Enum):
    """Why a mapped extraction stopped. Only `HEADER_CHECKSUM` can resume, once the
    header's bytes are written again and pass, and `NO_SIGNATURE`, once a volume has one."""
    def __new__(cls, value: str) -> Self: ...
    HEADER_CHECKSUM = "header_checksum"
    NOT_STORED = "not_stored"
    """A compressed member; `extract_rest()` extracts it and those after it."""
    SOLID = "solid"
    FILE_ENCRYPTION = "file_encryption"
    """A member encrypted with a RAR 1.5 or 2.0 cipher, which can't be decrypted partway."""
    HEADER_ENCRYPTION = "header_encryption"
    """The headers are encrypted and the extraction has no password for them, or the wrong
    one. A restart with the password carries on."""
    NO_SIGNATURE = "no_signature"
    """No volume starts with a RAR signature: SFX volumes, or not RAR."""
    RAR13 = "rar13"
    INVALID_HEADER = "invalid_header"
    VOLUME_SIZE = "volume_size"
    """The volume's headers run to `headers` bytes, not the `size` it was given."""
    UNKNOWN = "unknown"

class LeftOutKind(str, Enum):
    """Why a volume is no part of the set it was given for."""
    def __new__(cls, value: str) -> Self: ...
    NO_SIGNATURE = "no_signature"
    """It does not start with a RAR signature: an SFX volume, not RAR, or damaged there.
    Once its first bytes are written again and right, it is taken in."""
    OTHER_FORMAT = "other_format"
    """It is of another format than most volumes, or an archive of its own among them."""
    NO_PLACE = "no_place"
    """The place its headers record is another volume's, or past the set's last. Also given
    for one the set was extracted without, until its headers say more."""
    UNKNOWN = "unknown"

class Error(Exception):
    member: str | None
    """The member the error is about, when known; set on every error `on_member_error` is given."""
    written: list[Path] | None
    """Raised by `extract` or `extractall`, what it left on disk; see `extractall`. None elsewhere."""

class BadRarFile(Error):
    """The archive is damaged or malformed. In a volume set, `volume_index` names
    the volume the damage was traced to, counting the one opened as 0, and `path`
    the file it was read from; None when the error doesn't say or there was no file."""
    volume_index: int | None
    path: Path | None

class BadPassword(Error): ...
class PasswordRequired(Error): ...

class MissingVolume(Error):
    volume_index: int | None
    path: Path | None

class VolumeOrderError(Error):
    """`volumes` gave a volume out of order; `volume_index` is where the order broke."""
    volume_index: int | None

class ChecksumError(BadRarFile):
    member: str | None

class MemberCutShort(BadRarFile):
    """The file ends `present` bytes into the member's `packed` bytes of data.
    Only `salvage=True` reports it, after what decoded from those bytes was delivered."""
    member: str | None
    packed: int | None
    present: int | None

class MemberRanPastDeclaredSize(BadRarFile):
    """The member's data decodes past its `declared` size. Only `salvage=True`
    reports it, after the declared bytes were delivered."""
    member: str | None
    declared: int | None

class UnsupportedRarFeature(Error): ...
class NotRarFile(Error): ...
class UnsafeArchivePath(Error): ...

class LimitExceeded(Error):
    """A configured limit refused the archive or the write. `limit_kind` names
    the limit, such as "total_output", and the numbers are bytes, apart from
    "header_count", which counts headers. All are None when the limit gives
    no numbers; `used` and `dictionary_size` are None where it doesn't track them."""
    limit_kind: str | None
    limit: int | None
    required: int | None
    used: int | None
    dictionary_size: int | None

class MappedWriteError(OSError):
    """The `length` bytes at `offset` in `volume` did not land. `volume` is None once the
    extraction object is gone and it was another volume than the one written."""
    volume: MappedVolume | None
    offset: int | None
    length: int | None
    is_held: bool | None
    """Whether the bytes, in this volume or another, are held: the write itself landed, and the
    next one or `finish()` tries these again. Otherwise they are the write's own, and are to
    be written again."""

class UnsafeLinkWarning(UserWarning): ...

class Cancelled(Exception):
    """A CancellationToken or progress callback stopped the call. Not a rars.Error."""
    written: list[Path] | None
    """Raised by `extract` or `extractall`, what it left on disk; see `extractall`. None elsewhere."""

@final
class ProgressEvent:
    """What a `progress` callback is given. It is called on the thread that made the call,
    while decoding waits, and must not read an archive itself."""
    @property
    def phase(self) -> ProgressPhase: ...
    @property
    def completed(self) -> int: ...
    @property
    def total(self) -> int | None:
        """Bytes this phase will handle, or None while that isn't known yet."""
    @property
    def pass_number(self) -> int: ...
    @property
    def entry_name(self) -> bytes | None: ...
    @property
    def entry_index(self) -> int | None: ...
    @property
    def total_entries(self) -> int | None: ...
    @property
    def volume_index(self) -> int | None:
        """The volume being read, or the last one written, counting the first as 0. None outside a volume set."""
    @property
    def percentage(self) -> float | None: ...

@final
class CancellationToken:
    def __new__(cls) -> Self: ...
    def cancel(self) -> None: ...
    def is_cancelled(self) -> bool: ...

@final
class ReadOptions:
    def __new__(
        cls,
        *,
        max_member_output_bytes: int | None = None,
        max_total_output_bytes: int | None = None,
        max_reader_workspace_bytes: int | None = None,
        max_rar50_dictionary_bytes: int | None = None,
        max_rar50_buffered_member_bytes: int | None = None,
        max_header_count: int | None = None,
        max_header_bytes: int | None = None,
        legacy_name_encoding: str | None = None,
        allow_rar3_vm_programs: bool = False,
        threads: int | None = None,
    ) -> Self: ...
    @property
    def max_member_output_bytes(self) -> int | None: ...
    @property
    def max_total_output_bytes(self) -> int | None: ...
    @property
    def max_reader_workspace_bytes(self) -> int | None: ...
    @property
    def max_rar50_dictionary_bytes(self) -> int | None: ...
    @property
    def max_rar50_buffered_member_bytes(self) -> int | None: ...
    @property
    def max_header_count(self) -> int | None: ...
    @property
    def max_header_bytes(self) -> int | None: ...
    @property
    def legacy_name_encoding(self) -> str | None: ...
    @property
    def allow_rar3_vm_programs(self) -> bool: ...
    @property
    def threads(self) -> int | None: ...

@final
class WriterResources:
    def __new__(
        cls,
        *,
        memory_limit: int | None = None,
    ) -> Self: ...
    @property
    def memory_limit(self) -> int | None: ...

@final
class RarInfo:
    @property
    def member_index(self) -> int: ...
    @property
    def filename(self) -> str: ...
    @property
    def orig_filename_bytes(self) -> bytes: ...
    @property
    def file_size(self) -> int: ...
    @property
    def compress_size(self) -> int: ...
    @property
    def date_time(self) -> tuple[int, int, int, int, int, int] | None:
        """Whole-second local wall-clock fields, as zipfile.ZipInfo.date_time."""
    @property
    def mtime(self) -> float | None: ...
    @property
    def mtime_ns(self) -> int | None: ...
    @property
    def atime_ns(self) -> int | None: ...
    @property
    def birthtime_ns(self) -> int | None: ...
    @property
    def CRC(self) -> int | None: ...
    @property
    def host_os(self) -> int | None:
        """The stored host number. RAR 5 numbers hosts differently from RAR 1.5 to 4.x; use file_attr_kind."""
    @property
    def file_attr_kind(self) -> AttributeKind: ...
    @property
    def is_encrypted(self) -> bool: ...
    @property
    def is_stored(self) -> bool:
        """Whether the member's data is stored rather than compressed."""
    @property
    def is_link(self) -> bool:
        """Whether the member is a link, whose target RarFile.readlink() reads."""
    @property
    def is_solid(self) -> bool: ...
    @property
    def is_split_before(self) -> bool: ...
    @property
    def is_split_after(self) -> bool: ...
    @property
    def family(self) -> ArchiveFamily: ...
    @property
    def file_attr(self) -> int: ...
    @property
    def volume_index(self) -> int: ...
    def is_dir(self) -> bool: ...
    def __eq__(self, other: object, /) -> bool: ...
    def __hash__(self) -> int: ...

@final
class RarFile:
    def __new__(
        cls,
        source: _Source,
        mode: Literal["r"] = "r",
        *,
        password: _Password | None = None,
        options: ReadOptions | None = None,
        cancellation: CancellationToken | None = None,
        start: _VolumeStart = ...,
        volumes: list[_Source] | tuple[_Source, ...] | None = None,
        salvage: bool = False,
    ) -> Self:
        """Given the path of any volume of a set, reads the volumes `start` says: by default
        the whole set, as `VolumeStart` describes. Those after the first are found by name
        when a call needs them. With `volumes` the set is `source` and those.

        `salvage=True` reads what survives. Opening reads past damaged headers (see
        `header_damage`), lists a member the file is cut short inside (see `truncation`),
        and reads a volume set that begins late or ends early, leaving out the split
        members it holds only part of (see `incomplete_members`). Every later call
        delivers a damaged member's bytes, then reports its error to `on_member_error`
        or raises it.

        A wrong `password` raises `BadPassword` here only when the headers are encrypted.
        Otherwise reading a member it doesn't open raises it, since members can have
        different passwords; `check_password` tells beforehand whether a password fits.

        With `ReadOptions(legacy_name_encoding="detect")`, one encoding is guessed from
        the available legacy names. Detection also tries CP437, CP850, and CP852 when all
        non-ASCII legacy names are from RAR 1.3/1.4 or from MS-DOS, OS/2, or Windows hosts
        in RAR 1.5 through 4.x. Short DOS names can still be misread. Set the source code
        page explicitly when known.

        `mode` may only be `"r"`, as `RarFile` only reads; `RarBuilder` writes."""
    @property
    def legacy_name_encoding(self) -> str | None:
        """The resolved source encoding for legacy filenames."""
    def namelist(self) -> list[str]: ...
    def infolist(self) -> list[RarInfo]:
        """Every member of the volumes there are, one split across volumes once. When a later
        volume isn't there the list ends before it, as `missing_volume` tells, until it is."""
    def getinfo(self, member: _Member) -> RarInfo: ...
    def read(
        self,
        member: _Member,
        *,
        password: _Password | None = None,
        options: ReadOptions | None = None,
        progress: _Progress | None = None,
        cancellation: CancellationToken | None = None,
        volumes: Iterable[_Source] | None = None,
        on_member_error: _MemberErrorHandler | None = None,
    ) -> bytes:
        """`on_member_error` reports a member that fails instead of raising, as in
        `testrar`, and the member reads as what was delivered for it: everything decoded
        before the failure with `salvage=True`, else `b""`."""
    def open(
        self,
        member: _Member,
        *,
        password: _Password | None = None,
        options: ReadOptions | None = None,
        progress: _Progress | None = None,
        cancellation: CancellationToken | None = None,
        volumes: Iterable[_Source] | None = None,
        on_member_error: _MemberErrorHandler | None = None,
    ) -> IO[bytes]:
        """`on_member_error` works as in `read`."""
    def read_many(
        self,
        members: Iterable[_Member],
        *,
        password: _Password | None = None,
        options: ReadOptions | None = None,
        progress: _Progress | None = None,
        cancellation: CancellationToken | None = None,
        volumes: Iterable[_Source] | None = None,
        on_member_error: _MemberErrorHandler | None = None,
    ) -> list[bytes]:
        """`on_member_error` works as in `read`, for each member that fails."""
    def extract(
        self,
        member: _Member,
        path: _StrPath | None = None,
        *,
        password: _Password | None = None,
        overwrite: _Overwrite = ...,
        options: ReadOptions | None = None,
        progress: _Progress | None = None,
        cancellation: CancellationToken | None = None,
        volumes: Iterable[_Source] | None = None,
        restore_times: bool = True,
        restore_modes: bool = True,
        symlinks: _Symlinks = ...,
        in_place: bool = False,
        flatten: bool = False,
        mark_of_the_web: _MarkOfTheWeb = ...,
    ) -> Path:
        """`overwrite`, `symlinks` and `mark_of_the_web` work as in `extractall`, with the
        same defaults."""
    def extractall(
        self,
        path: _StrPath | None = None,
        members: Iterable[_Member] | None = None,
        *,
        password: _Password | None = None,
        overwrite: _Overwrite = ...,
        options: ReadOptions | None = None,
        progress: _Progress | None = None,
        cancellation: CancellationToken | None = None,
        volumes: Iterable[_Source] | None = None,
        restore_times: bool = True,
        restore_modes: bool = True,
        symlinks: _Symlinks = ...,
        in_place: bool = False,
        flatten: bool = False,
        on_member_error: _MemberErrorHandler | None = None,
        keep_broken: bool = False,
        mark_of_the_web: _MarkOfTheWeb = ...,
    ) -> list[Path]:
        """Any exception it raises, a callback's own included, carries `written`: the paths
        left on disk, listed as the return value lists them, followed with `in_place=True`
        by any file opened in place that never verified and could not be removed.
        Removing them removes everything the call wrote.
        `on_member_error` works as in `testrar`, and no output of a failed member is kept.
        It is also given a member whose name or symbolic link the file system refuses.
        `keep_broken=True`, with `salvage=True`, keeps it under its own name, holding what
        was delivered for it, unless it failed on its password.
        `restore_modes` sets the recorded modes on Unix, and 0o444 on a DOS read-only file.
        A time or mode the file system refuses is left as it is.
        `overwrite` is False (the default) to refuse an existing file, True to replace it,
        or `"rename"` to write beside it as `name(N).ext`. A symlink there is replaced itself,
        never followed. Members that repeat a name are likewise refused, the last kept, or
        numbered.
        `symlinks` chooses which symlinks and junctions are made, `"inside"` by default; see
        `Symlinks`. A hard link to a symlink is checked as a symlink stored there would be.
        `mark_of_the_web` chooses what of the archive's Mark of the Web each extracted file
        carries on Windows: `"zone"` (the default) its zone alone, `"everything"` the whole
        stream, `"off"` none; on macOS, the first two carry its quarantine. The `rars` and
        `unrars` commands mark nothing unless asked. It needs a `RarFile` opened from a path."""
    def testrar(
        self,
        *,
        password: _Password | None = None,
        options: ReadOptions | None = None,
        progress: _Progress | None = None,
        cancellation: CancellationToken | None = None,
        volumes: Iterable[_Source] | None = None,
        on_member_error: _MemberErrorHandler | None = None,
    ) -> None:
        """`on_member_error` carries on past each member that fails, calling it with the
        error, whose `member` names it; raise from it to stop. An I/O error still raises.
        So does a wrong password, unless it is known to open something else: any member of
        a RAR 5 archive, or the headers or an earlier member of an older one. The archive
        comment isn't tested."""
    @property
    def truncation(self) -> Truncation | None:
        """Where the file ends early, or None. With `salvage=True`, the first volume read that does."""
    @property
    def incomplete_members(self) -> list[IncompleteMember]:
        """The split members `salvage=True` or `start="here"` left out of a volume set."""
    @property
    def missing_volume(self) -> int | None:
        """The volume `infolist()` stops short of because it isn't there, counting the first one
        read as 0. None when the set is whole, or opened with `start="only_this"`.

        RAR 1.3 to 2.0 volumes don't record that another follows, so there only a member that
        goes on into it tells."""
    @property
    def header_damage(self) -> list[HeaderDamage]:
        """The damaged headers `salvage=True` read past, in file order; empty without it."""
    @property
    def comment(self) -> bytes | None:
        """The archive comment, as `read_comment` returns it."""
    def read_comment(
        self,
        *,
        password: _Password | None = None,
        options: ReadOptions | None = None,
        cancellation: CancellationToken | None = None,
    ) -> bytes | None:
        """The archive comment. Only a RAR 1.5-4 comment's checksum is checked, so a damaged
        RAR 5 one can come back altered."""
    @property
    def needs_password(self) -> bool: ...
    def member_comment(
        self,
        member: _Member,
        *,
        password: _Password | None = None,
        options: ReadOptions | None = None,
        cancellation: CancellationToken | None = None,
    ) -> bytes | None: ...
    def readlink(
        self,
        member: _Member,
        *,
        password: _Password | None = None,
        options: ReadOptions | None = None,
        cancellation: CancellationToken | None = None,
    ) -> bytes: ...
    def volume_paths(self) -> list[Path]: ...
    @property
    def sfx_offset(self) -> int: ...
    @property
    def family(self) -> ArchiveFamily: ...
    @property
    def is_volume(self) -> bool: ...
    @property
    def volume_index(self) -> int | None: ...
    @property
    def is_first_volume(self) -> bool | None: ...
    @property
    def volume_naming(self) -> VolumeNaming: ...
    def close(self) -> None: ...
    @property
    def closed(self) -> bool: ...
    @property
    def start(self) -> VolumeStart: ...
    def __enter__(self) -> Self: ...
    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> Literal[False]: ...
    def __iter__(self) -> Iterator[RarInfo]: ...
    def __len__(self) -> int: ...
    def __contains__(self, member: object, /) -> bool: ...

@final
class RarBuilder:
    def __new__(
        cls,
        version: ArchiveVersion | str = "rar50",
        *,
        level: int = 3,
        solid: bool = False,
        password: _Password | None = None,
        encrypt_headers: bool = False,
        blake2sp: bool = False,
        comment: str | bytes | None = None,
        recovery_percent: int | None = None,
        volume_size: int | None = None,
        resources: WriterResources | None = None,
    ) -> Self: ...
    @staticmethod
    def from_archive(
        source: RarFile | _Source,
        *,
        password: _Password | None = None,
        options: ReadOptions | None = None,
        volumes: Iterable[_Source] | None = None,
        cancellation: CancellationToken | None = None,
        preserve: bool = True,
        staging_dir: _StrPath | None = None,
        max_staged_bytes: int | None = None,
    ) -> RarBuilder:
        """A builder holding `source`'s members, to edit and write again.

        `password` reads the source; without one, a `RarFile` source's own is used. With
        `preserve`, encrypted members are written under the same password."""
    def add(self, path: _StrPath, arcname: _NewName | None = None) -> None: ...
    def add_directory(
        self,
        arcname: _NewName,
        *,
        mtime: float | None = None,
        mode: int | None = None,
    ) -> None: ...
    def add_bytes(
        self,
        data: Buffer,
        arcname: _NewName,
        *,
        mtime: float | None = None,
        mode: int | None = None,
    ) -> None: ...
    def member_ids(self) -> list[int]: ...
    def remove(self, member: int | _Member) -> None: ...
    def rename(self, member: int | _Member, new: _NewName) -> None: ...
    def add_unix_symlink(
        self,
        arcname: _NewName,
        target: _NewName,
        *,
        target_is_directory: bool = False,
        mtime: float | None = None,
        mode: int | None = None,
    ) -> None: ...
    def set_times(
        self,
        member: int | _Member,
        *,
        mtime_ns: int | None = None,
        atime_ns: int | None = None,
        birthtime_ns: int | None = None,
    ) -> None: ...
    def set_member_comment(
        self,
        member: int | _Member,
        comment: str | bytes | None = None,
    ) -> None: ...
    def to_bytes(
        self,
        *,
        progress: _Progress | None = None,
        cancellation: CancellationToken | None = None,
    ) -> bytes: ...
    def write(
        self,
        path: _StrPath,
        *,
        overwrite: bool = False,
        progress: _Progress | None = None,
        cancellation: CancellationToken | None = None,
    ) -> list[Path]: ...

@final
class RepairReport:
    @property
    def changed(self) -> bool: ...
    @property
    def data_repaired(self) -> bool: ...
    @property
    def recovery_record_rebuilt(self) -> bool: ...
    @property
    def end_record_rebuilt(self) -> bool: ...
    @property
    def available_recovery_shards(self) -> int | None:
        """Recovery shards found whole: one that lost some of its chunks doesn't count, though the rest are used."""
    @property
    def expected_recovery_shards(self) -> int | None: ...

@final
class RepairResult:
    @property
    def data(self) -> bytes | None: ...
    @property
    def report(self) -> RepairReport: ...

@final
class RepairedVolume:
    @property
    def name(self) -> str: ...
    @property
    def state(self) -> VolumeRepairState: ...
    @property
    def data(self) -> bytes | None: ...

@final
class VolumeRepairResult:
    @property
    def volumes(self) -> list[RepairedVolume]:
        """Every volume of the set, in order."""
    @property
    def damaged_recovery(self) -> list[int]:
        """The recovery volumes too damaged to use, by their place in `sources`."""

@final
class PasswordCheck:
    @property
    def correct(self) -> _Password | None: ...
    @property
    def undetermined(self) -> list[_Password]: ...
    @property
    def archive(self) -> RarFile | None: ...
    @property
    def needs_password(self) -> bool: ...

@final
class Truncation:
    """Where an archive's file ends early; every member listed before it is whole.
    `str()` describes it."""
    @property
    def block(self) -> TruncatedBlock: ...
    @property
    def name(self) -> bytes | None:
        """The stored name of a cut member or service block."""
    @property
    def offset(self) -> int: ...
    @property
    def started(self) -> bool:
        """Whether any of the block is in the file."""
    @property
    def members_complete(self) -> bool:
        """Whether the cut can have lost no member: the file ends in or just before
        the end block, quick-open block or recovery record of an archive that is
        not a volume."""
    @property
    def volume_index(self) -> int: ...

@final
class IncompleteMember:
    """A split member left out because part of it is in a volume that isn't read."""
    @property
    def filename(self) -> str: ...
    @property
    def orig_filename_bytes(self) -> bytes: ...
    @property
    def volume_index(self) -> int:
        """The first volume holding part of it, counting the one opened as 0."""
    @property
    def missing(self) -> MissingPart: ...

@final
class HeaderDamage:
    """A damaged header `salvage=True` read past. `str()` describes it."""
    @property
    def offset(self) -> int:
        """File offset of the header, in its volume."""
    @property
    def kind(self) -> HeaderDamageKind: ...
    @property
    def volume_index(self) -> int:
        """The volume it is in, counting the one opened as 0."""

@final
class MappedExtraction:
    """Extracts a volume set of stored members while its volumes arrive, writing member
    data straight into the members' outputs under `directory`, and headers and service
    data into an append-only journal per volume under `admin`, the caller's directory
    for the download's state, or `directory/.rars-mapped` without one; nothing is written
    at a volume's path. Bytes that arrive before the headers that place them are held in
    memory, up to `hold_budget` bytes (256 MiB by default), and spilled past it to a
    scratch file per volume in `admin`, or to the journals once the set has stopped.
    Outputs are staged under `directory/.rars-mapped` until they are put in
    place. Creating one again with the same directories and volume paths replays the
    journals and carries on after a restart. `close()` keeps the bytes held in memory for
    it too, which a crash loses, as either does what is in a scratch file; each volume's
    `received()` says what to fetch again. The journals are deleted once the set is
    complete, or after `finish()` not until `close()`, so a repair can read the volumes
    back. Every method may be called from any thread; none relies on the GIL.

    With `keep_journals`, a complete set keeps its journals until `close(remove=True)`, so its
    volumes still read back whole, after a restart too, which is to be given the same. Those
    of a compressed set are as large as its volumes, unless `rebuild_packed` is given too. A
    journal then lets go of packed data as `extract_rest()` is past it, where the extracted
    file and a small record give it again, as they do for video and other data that barely
    compresses. Its volumes read back only while that file stays as it is, where it is. Only
    RAR 5 members too large to decode in memory have it, and it takes several times the CPU
    time their decoding does. A decode that fails leaves what it had of a file with the
    staged outputs, for the volumes to read back from, until the next or
    `close(remove=True)`. What is held in memory as it is decoded is let go of too, and never
    written, so with the decode keeping up a small `hold_budget` saves most of the writes.
    `set_rebuild_packed()` changes the setting.

    `password` decrypts AES-encrypted members and headers. Without it, or with one a RAR 5
    check value refuses, a header-encrypted set stops with `MappedStopKind.HEADER_ENCRYPTION`
    and an encrypted member fails with `MemberFailureKind.PASSWORD`. RAR 2.9-4 records no
    check value, so there a wrong password shows as checksum failures.

    `restore_times` and `restore_modes` work as in `extractall`. A restart is to be given the
    same `restore_modes`, as an output is created with the mode it is to have."""
    def __new__(
        cls,
        directory: _StrPath,
        admin: _StrPath | None = None,
        *,
        password: _Password | None = None,
        hold_budget: int | None = None,
        restore_times: bool = True,
        restore_modes: bool = True,
        keep_journals: bool = False,
        rebuild_packed: bool = False,
    ) -> Self: ...
    def volume(
        self,
        path: _StrPath,
        name_hint: str | None = None,
        size: int | None = None,
        present: Iterable[tuple[int, int]] | None = None,
    ) -> MappedVolume:
        """The mapped volume named by `path`, whose file name names its journal in `admin`;
        nothing is written at `path`. `name_hint` orders an old-style volume until its end
        block does, and defaults to the file name. `size` is the size PAR2 records, which a
        repair through the volume needs, and which lets outputs have their disk space
        reserved. With `present`, the `(offset, length)` ranges of a
        file written plainly at `path` until now are taken in as received, and the file is
        then removed."""
    def events(self) -> list[MappedEvent]:
        """Takes the events writes have queued since the last call."""
    def status(self) -> MappedStatus: ...
    def finish(self) -> MappedStatus:
        """Says nothing more is coming, since a missing article never arrives and older
        sets may not mark their last volume, and reports what needs repair."""
    def extract_rest(self) -> list[Path]:
        """Once the set stopped at a compressed member, extracts that member and every
        one after it, as `extractall` does, and returns the paths written. It waits for bytes
        still to arrive, so call it from a thread that writes no volume. A RAR 1.3 to 2.x set
        also waits for `finish()`, as does a lone archive while other volumes given have yet to
        show where they belong. `status()` says how far it has got and what it waits for.
        Raises `ValueError` if the extraction is finished with bytes
        missing, and `MissingVolume` if none of a volume came. After an error no file or link it
        extracted is left, though directories are, and it may be called again once what was
        missing or damaged is written. `close()` ends it with `ValueError`, for good.

        Where a file or link goes may hold it already, from before a restart. One that is the
        same is kept, its path returned with the others, and any other is an error."""
    def set_hold_budget(self, hold_budget: int) -> None:
        """Sets `hold_budget`, as when several sets share one limit. Lowering it spills nothing
        until more is written."""
    def set_rebuild_packed(self, rebuild_packed: bool) -> None:
        """Sets `rebuild_packed`. Turned off while `extract_rest()` is under way, as when a
        repair will need the volumes, no journal lets go of any more; what one has let go of
        still reads back."""
    def infolist(self) -> list[RarInfo]:
        """Every member its headers have shown so far, in set order. A `RarInfo` compares
        equal to the same member's from this extraction. Its `host_os` is None; use
        `file_attr_kind`."""
    def close(self, remove: bool = False) -> None:
        """Lets go of held bytes, and of the journals of a complete set not told to keep
        them. With `remove`, deletes the staged outputs and every journal, for a download
        that is deleted; outputs already verified stay, as does what an earlier run left of a
        volume not added since. Otherwise leaves the rest for a restart, or for a later
        `close(remove=True)` to delete. Closing again carries on with a close that failed.
        Any other call on it or its volumes then raises `ValueError`."""
    def __enter__(self) -> Self: ...
    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> bool:
        """Closes it without `remove`."""

@final
class MappedVolume:
    """One volume of a `MappedExtraction`, written and read by offset as if it were a file.
    Pieces may arrive in any order and from any thread, and its methods release the GIL
    for their I/O."""
    @property
    def path(self) -> str: ...
    @property
    def size(self) -> int:
        """The size it was given, else the size its headers fix, else the furthest byte written."""
    def set_size(self, size: int) -> None:
        """Sets its size once, for a caller that learns it after writing; a second time
        raises `ValueError`. Headers that disagree stop the set with `VOLUME_SIZE`."""
    def write(self, data: Buffer, offset: int) -> int:
        """Writes all of `data` at `offset` in the volume and returns its length once every
        byte is in an output, the journal or held. Held bytes can be lost on a crash, and are
        then left out of `received()` after a restart. A failed write raises `MappedWriteError`,
        which names what did not land."""
    def read(self, offset: int, length: int) -> bytes:
        """The volume's bytes as received, for PAR2: member data from the outputs and the
        rest from the journal or held bytes, zeros where nothing was written. Raises `OSError` for
        anything but member data once its journals are gone."""
    def received(self) -> list[tuple[int, int]]:
        """The `(offset, length)` ranges the journal and outputs keep, which a restart
        need not fetch again; held bytes are not among them."""
    def rename(self, path: _StrPath) -> None:
        """Renames the volume, its journal and its spill file."""
    def close(self) -> None:
        """Closes the volume's journal; a later write, read or repair opens it again. Does
        nothing once the extraction is closed."""
    def __rars_positional_io__(self) -> object:
        """A PyCapsule named "rars_positional_io", for native code to read and write the
        volume by offset from any thread, with or without the GIL. Its pointer is a
        `rars_positional_io`:

            typedef struct {
                int32_t kind;
                int32_t code;
                char message[256];
            } rars_positional_io_error;

            typedef struct {
                uint32_t version;      /* 1; another means another layout */
                uint32_t struct_size;  /* sizeof(rars_positional_io); grows as fields are added */
                void *self;
                int (*size)(void *self, uint64_t *size, rars_positional_io_error *error);
                int (*read_at)(void *self, uint64_t offset, void *buffer, size_t length,
                               rars_positional_io_error *error);
                int (*write_at)(void *self, uint64_t offset, const void *data,
                                size_t length, rars_positional_io_error *error);
            } rars_positional_io;

        Pass the table's `self` to each function. They return 0, or -1 after filling
        `error` unless it is NULL. `size` gives the same value as the `size` property.
        `read_at` and `write_at` transfer all `length` bytes or fail, as `read` and
        `write` do; a failed `write_at` may have written some of them.

        `kind` is 1 for a system error, with its number in `code` (`errno`, or the
        Windows error code), 2 once the extraction is closed, and 3 for anything else. It is
        4 when all of a `write_at` landed but bytes that are held did not, with any error
        number in `code`; the next write or `finish()` tries those again.
        `message` is NUL-terminated UTF-8, cut to fit, and empty for kind 2.

        The table lives as long as the capsule. It may be copied, and its `self` stays
        valid while the capsule or this object lives. Closing the extraction waits for
        calls in flight; `close()` on the volume does not stop later calls."""

@final
class MappedStop:
    @property
    def kind(self) -> MappedStopKind: ...
    @property
    def volume(self) -> MappedVolume | None: ...
    @property
    def offset(self) -> int | None:
        """Where the header it stopped at starts in `volume`."""
    @property
    def name(self) -> str | None:
        """The member it stopped at, for `NOT_STORED` and `FILE_ENCRYPTION`."""
    @property
    def size(self) -> int | None: ...
    @property
    def headers(self) -> int | None: ...

@final
class MappedEvent:
    @property
    def kind(self) -> MappedEventKind: ...
    @property
    def member(self) -> RarInfo | None: ...
    @property
    def path(self) -> Path | None:
        """Where a verified member's output now is."""
    @property
    def failure(self) -> MemberFailureKind | None: ...
    @property
    def volume(self) -> MappedVolume | None:
        """The volume whose part failed, for `PART_CHECKSUM`."""
    @property
    def message(self) -> str | None: ...
    @property
    def stop(self) -> MappedStop | None: ...

@final
class MappedMemberStatus:
    @property
    def info(self) -> RarInfo: ...
    @property
    def written(self) -> int:
        """How many bytes of its contents have been written."""
    @property
    def state(self) -> MappedMemberState: ...
    @property
    def path(self) -> Path | None:
        """Where a verified member's output is; None for one with no output of its own."""
    @property
    def staged(self) -> Path | None:
        """Where its output is until it is put in place."""

@final
class MappedRestStatus:
    """How far an `extract_rest()` has got."""
    @property
    def extracted(self) -> int:
        """How many members it has put in place, directories and links among them."""
    @property
    def read(self) -> list[tuple[MappedVolume, int]]:
        """How far into each volume it has read, in set order up to the one it is reading.
        Those before that count in full."""

@final
class MappedStatus:
    @property
    def state(self) -> MappedSetState: ...
    @property
    def members(self) -> list[MappedMemberStatus]: ...
    @property
    def needed(self) -> list[tuple[MappedVolume, int, int]]:
        """The `(volume, offset, length)` ranges the set waits on before it can place more, or
        an `extract_rest()` before it can go on, for a downloader to fetch first."""
    @property
    def stop(self) -> MappedStop | None: ...
    @property
    def left_out(self) -> list[tuple[MappedVolume, LeftOutKind]]:
        """The volumes that are no part of the set, such as another download's file, which
        nothing else here counts. Until the set is complete, more headers can change which
        they are, so go on writing them. Each can be read as received until the extraction closes."""
    @property
    def held(self) -> int:
        """Bytes in memory or spilled that wait for the headers that place them, or for an
        `extract_rest()` to read them. A downloader throttles the set as this nears its
        `hold_budget`, but goes on fetching what is `needed`, or neither moves again. That
        can't name a volume not added yet, so add them all first, and those of a RAR 1.3 to
        2.x set with their `size`, as without it they are only read after `finish()`."""
    @property
    def memory(self) -> int:
        """Bytes in memory, which `hold_budget` limits."""
    @property
    def rest(self) -> MappedRestStatus | None:
        """None until `extract_rest()` is called, and once it fails, as it then starts over."""

def is_rarfile(source: _Source) -> bool: ...
def is_rarfile_sfx(source: _Source) -> bool: ...
def check_password(
    source: Buffer | _StrPath,
    candidates: Iterable[_Password],
    *,
    allow_truncated: bool = False,
    options: ReadOptions | None = None,
    cancellation: CancellationToken | None = None,
) -> PasswordCheck:
    """Tries `candidates` in order against one volume, stopping at the first proved correct.
    One is correct only if it fits every encrypted member.

    With `allow_truncated`, a volume cut short inside a member, as one still downloading is, goes
    by the member headers in its first 128 KiB, and the check's `archive` is None. An encrypted
    member after those is not seen. Without it such a volume raises `BadRarFile`."""
def repair(
    source: _Source,
    *,
    password: _Password | None = None,
    output: _StrPath | None = None,
    overwrite: bool = False,
    options: ReadOptions | None = None,
    cancellation: CancellationToken | None = None,
) -> RepairResult: ...
def repair_volumes(
    sources: Iterable[_Source],
    *,
    output: _StrPath | None = None,
    overwrite: bool = False,
    cancellation: CancellationToken | None = None,
) -> VolumeRepairResult:
    """Rebuild the missing and damaged volumes of a set from its recovery volumes
    (`.rev` files), RAR 3 or RAR 5.

    `sources` are the set's files in any order, volumes and recovery volumes alike.
    A path, or a file object's `name`, tells where a RAR 3 volume belongs; without
    one its headers are asked, unless they are encrypted. RAR 3 recovery volumes
    named like `set_4_2_1.rev` can't be used without their name. RAR 5 volumes are
    recognised by checksum. The whole set is held in memory.

    The volumes are named after the first one given with a name, or
    `repaired.part1.rar` and on. With `output`, a directory made if need be, they
    are written there and `data` is None. An existing file is refused, before
    anything is written, unless `overwrite=True`; that also removes the volumes a
    longer set there had past them, and those of `sources` given as paths that the
    new ones replace under another case of their names.

    A recovery volume too damaged to use is left out and listed in
    `damaged_recovery`. Raises, with nothing written, when too much is missing or
    damaged to rebuild; the message names the recovery volumes left out. Cancelling
    takes effect between files, not while volumes are rebuilt."""
