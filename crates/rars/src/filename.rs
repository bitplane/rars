//! Conversion at the boundary between archive member names and native paths.
//!
//! Legacy byte names have no reliably inferable code page. On Unix they remain
//! bytes; Unicode legacy names have already been decoded by the format reader.
//! RAR5 archive names remain in their wire encoding in member metadata and lookup
//! APIs. Its Unix byte mapping is applied only when importing/exporting paths.

use crate::{Error, Result};
use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

/// Native filename bytes on Unix, UTF-8 elsewhere. Never substitutes characters.
pub fn native_bytes(name: &OsStr) -> Result<&[u8]> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(name.as_bytes())
    }
    #[cfg(not(unix))]
    {
        name.to_str()
            .map(str::as_bytes)
            .ok_or(Error::InvalidArgument(
                "native filename cannot be represented as Unicode",
            ))
    }
}

/// Convert decoded filename bytes to a native name without replacement.
/// Non-Unix platforms require Unicode; an unspecified legacy code page is not
/// guessed. This function does not validate paths or decode RAR5 wire names.
pub fn native_string(name: &[u8]) -> Result<OsString> {
    Ok(native_str(name)?.to_os_string())
}

/// Borrows decoded filename bytes as a native name without replacement.
/// Like [`native_string`], this does not validate paths or decode RAR5 wire names.
pub fn native_str(name: &[u8]) -> Result<&OsStr> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(OsStr::from_bytes(name))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(name).map(OsStr::new).map_err(|_| {
            Error::InvalidArgument(
                "archive name requires an explicit legacy code page on this platform",
            )
        })
    }
}

/// Constructs a nonempty native relative path from already decoded name bytes.
///
/// Callers choose whether backslashes separate components (legacy RAR) or remain
/// literal characters (RAR5 on Unix). Native platform path syntax still applies.
/// Rejects NUL, drive prefixes, roots and parent components; removes `.` and
/// repeated separators. Filename interpretation and identity preflight remain
/// separate caller policies.
pub fn relative_path(name: &[u8], backslash_separator: bool) -> Result<PathBuf> {
    if name.contains(&0) {
        return Err(Error::UnsafePath("unsafe archive path contains NUL byte"));
    }
    let bytes = if backslash_separator && name.contains(&b'\\') {
        Cow::Owned(
            name.iter()
                .map(|&byte| if byte == b'\\' { b'/' } else { byte })
                .collect::<Vec<_>>(),
        )
    } else {
        Cow::Borrowed(name)
    };
    let text = native_str(&bytes)?;
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(Error::UnsafePath("unsafe archive path"));
    }
    let mut out = PathBuf::new();
    for component in Path::new(text).components() {
        match component {
            // On Windows `C:` after another part is a name here, and would replace
            // the path so far as a drive.
            Component::Normal(part)
                if matches!(
                    Path::new(part).components().next(),
                    Some(Component::Normal(_))
                ) =>
            {
                out.push(part)
            }
            Component::CurDir => {}
            _ => return Err(Error::UnsafePath("unsafe archive path")),
        }
    }
    if out.as_os_str().is_empty() {
        return Err(Error::InvalidHeader("empty archive path"));
    }
    Ok(out)
}

/// Where a member goes under the output directory, rewriting a name that would
/// leave it as the reference does rather than refusing it: the name ends at a NUL;
/// a leading `//server/share/`, leading separators and leading runs of dots go;
/// everything up to the last `..` goes; `.` and repeated separators vanish.
/// Each part left then follows `rules`. `None` when nothing is left, which
/// extraction passes over. A bare `.` or `..`, and a file name ending in a
/// separator, are refused, as the reference can't create them either.
pub fn output_relative_path(
    name: &[u8],
    backslash_separator: bool,
    directory: bool,
    rules: NameRules,
) -> Result<Option<PathBuf>> {
    let name = name.split(|&byte| byte == 0).next().unwrap_or_default();
    let bytes: Cow<'_, [u8]> = if backslash_separator && name.contains(&b'\\') {
        Cow::Owned(
            name.iter()
                .map(|&byte| if byte == b'\\' { b'/' } else { byte })
                .collect(),
        )
    } else {
        Cow::Borrowed(name)
    };
    let unsafe_path = || Error::UnsafePath("unsafe archive path");
    if matches!(&*bytes, b"." | b"..") {
        return Err(unsafe_path());
    }
    let mut rest: &[u8] = &bytes;
    if let Some(unc) = rest
        .strip_prefix(b"//")
        .filter(|unc| unc.first() != Some(&b'/'))
    {
        let mut parts = unc.splitn(3, |&byte| byte == b'/');
        if let (Some(_server), Some(_share), Some(path)) =
            (parts.next(), parts.next(), parts.next())
        {
            rest = path;
        }
    }
    let trailing = rest.ends_with(b"/");
    let parts: Vec<&[u8]> = rest
        .split(|&byte| byte == b'/')
        .filter(|part| !part.is_empty() && *part != b".")
        .collect();
    let after_parent = parts
        .iter()
        .rposition(|part| *part == b"..")
        .map_or(0, |at| at + 1);
    let mut parts = &parts[after_parent..];
    while let [first, more @ ..] = parts {
        let followed = !more.is_empty() || trailing;
        if !(followed && first.iter().all(|&byte| byte == b'.')) {
            break;
        }
        parts = more;
    }
    if parts.is_empty() {
        return Ok(None);
    }
    if trailing && !directory {
        return Err(unsafe_path());
    }
    let mut out = PathBuf::new();
    for &part in parts {
        let part = rules.component(part);
        let part = native_str(&part)?;
        match Path::new(part).components().collect::<Vec<_>>()[..] {
            [Component::Normal(normal)] => out.push(normal),
            _ => return Err(unsafe_path()),
        }
    }
    Ok(Some(out))
}

/// The file names a destination can hold. [`output_relative_path`] rewrites
/// each part of a member's path to follow them once the path stays inside.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NameRules {
    windows: bool,
}

impl NameRules {
    /// Any name: only the rewriting that keeps a path inside applies.
    pub const ANY: Self = Self { windows: false };
    /// Names any version of Windows creates as asked, so a device name with an
    /// extension is renamed too, though Windows 11 would create it.
    pub const WINDOWS: Self = Self { windows: true };

    /// The rules of the platform this was built for.
    pub const fn host() -> Self {
        if cfg!(windows) {
            Self::WINDOWS
        } else {
            Self::ANY
        }
    }

    pub(crate) const fn windows(self) -> bool {
        self.windows
    }

    fn component(self, part: &[u8]) -> Cow<'_, [u8]> {
        if self.windows {
            Cow::Owned(windows_component(part))
        } else {
            Cow::Borrowed(part)
        }
    }
}

/// Names that open a device rather than a file on Windows, whatever their case,
/// and on older versions with an extension or trailing spaces too.
const WINDOWS_DEVICES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM1", "COM2", "COM3", "COM4", "COM5",
    "COM6", "COM7", "COM8", "COM9", "COM¹", "COM²", "COM³", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5",
    "LPT6", "LPT7", "LPT8", "LPT9", "LPT¹", "LPT²", "LPT³",
];

/// A path part as the reference would write it on Windows, decided up front rather
/// than after Windows refuses it: a character Windows can't hold, or a final `.` or
/// space it would drop, becomes `_`, and a device name gains a `_` prefix.
fn windows_component(part: &[u8]) -> Vec<u8> {
    let mut part: Vec<u8> = part
        .iter()
        .map(|&byte| match byte {
            b'<' | b'>' | b':' | b'"' | b'/' | b'\\' | b'|' | b'?' | b'*' | 0..=31 => b'_',
            byte => byte,
        })
        .collect();
    let stem = part.split(|&byte| byte == b'.').next().unwrap_or_default();
    if WINDOWS_DEVICES.iter().any(|device| {
        stem.trim_ascii_end()
            .eq_ignore_ascii_case(device.as_bytes())
    }) {
        part.insert(0, b'_');
    }
    if let Some(last @ (b'.' | b' ')) = part.last_mut() {
        *last = b'_';
    }
    part
}

/// Joins normal relative components to a caller-selected, trusted root.
/// Rejects existing symlinks in appended components; an empty relative path
/// returns the root. This does not create or open files. Symlink checks are a
/// snapshot; callers control subsequent filesystem access and publication.
pub fn checked_output_path(root: &Path, relative: &Path) -> Result<PathBuf> {
    let mut path = root.to_path_buf();
    for component in relative.components() {
        let Component::Normal(part) = component else {
            return Err(Error::UnsafePath("unsafe archive path"));
        };
        path.push(part);
        if std::fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.file_type().is_symlink())
        {
            return Err(Error::UnsafePath("unsafe archive path crosses symlink"));
        }
    }
    Ok(path)
}

/// As [`checked_output_path`], but a symlink at the last component is
/// reported, not refused: for a caller that replaces it or goes beside it and
/// never follows it.
pub(crate) fn checked_output_entry(root: &Path, relative: &Path) -> Result<(PathBuf, bool)> {
    let mut parents = relative.components();
    let Some(Component::Normal(name)) = parents.next_back() else {
        return Err(Error::UnsafePath("unsafe archive path"));
    };
    let path = checked_output_path(root, parents.as_path())?.join(name);
    let symlink =
        std::fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.file_type().is_symlink());
    Ok((path, symlink))
}

/// Encode native Unix filename bytes as a RAR5 UTF-8 name.
///
/// Valid UTF-8 is unchanged unless it contains the reserved U+FFFE marker.
/// Otherwise high bytes are mapped to U+E080..U+E0FF with a U+FFFE marker.
/// Mapping all high bytes in this case also protects literal private-use
/// characters and literal markers from being confused with encoded bytes.
/// See <https://www.rarlab.com/technote.htm>.
pub fn encode_rar50(name: &[u8]) -> Cow<'_, [u8]> {
    if std::str::from_utf8(name).is_ok_and(|s| !s.contains('\u{fffe}')) {
        return Cow::Borrowed(name);
    }
    let mut out = String::from("\u{fffe}");
    for &byte in name {
        out.push(if byte < 0x80 {
            char::from(byte)
        } else {
            char::from_u32(0xe000 + u32::from(byte)).expect("mapped high byte")
        });
    }
    Cow::Owned(out.into_bytes())
}

/// Encode a renamed legacy Unicode entry without relying on a code page.
/// Full UTF-16 units make the Unicode stream independent of the ASCII fallback.
#[cfg(any(test, feature = "write"))]
pub(crate) fn encode_legacy_unicode(name: &[u8]) -> Result<Vec<u8>> {
    validate_relative(name)?;
    let text = std::str::from_utf8(name)
        .map_err(|_| Error::InvalidArgument("renaming a Unicode entry requires a UTF-8 name"))?;
    let mut raw: Vec<u8> = text
        .chars()
        .map(|ch| if ch.is_ascii() { ch as u8 } else { b'_' })
        .collect();
    raw.extend_from_slice(&[0, 0]);
    let units: Vec<u16> = text.encode_utf16().collect();
    for group in units.chunks(4) {
        raw.push(0xaa); // Four full UTF-16 commands; unused low bits are ignored.
        for unit in group {
            raw.extend_from_slice(&unit.to_le_bytes());
        }
    }
    if raw.len() > usize::from(u16::MAX) - 32 {
        return Err(Error::InvalidArgument(
            "legacy Unicode filename is too long",
        ));
    }
    Ok(raw)
}

/// Restore a RAR5 Unix mapped name to filename bytes. Call only when writing to
/// a filesystem whose names are bytes; the mark means the same whatever the
/// member's host. Unmarked names, including malformed UTF-8 from tolerant
/// archive readers, retain their exact bytes.
pub fn decode_rar50(name: &[u8]) -> Cow<'_, [u8]> {
    let Ok(text) = std::str::from_utf8(name) else {
        return Cow::Borrowed(name);
    };
    if !text.contains('\u{fffe}') {
        return Cow::Borrowed(name);
    }
    let mut out = Vec::with_capacity(name.len());
    for ch in text.chars() {
        match ch {
            '\u{fffe}' => {}
            '\u{e080}'..='\u{e0ff}' => out.push((ch as u32 - 0xe000) as u8),
            _ => out.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    Cow::Owned(out)
}

/// Validate relative member identity using ASCII path syntax, independently of
/// filename encoding and of the destination filesystem.
pub(crate) fn validate_relative(name: &[u8]) -> Result<()> {
    if name.contains(&0) {
        return Err(Error::UnsafePath("unsafe archive path contains NUL byte"));
    }
    if name.first().is_some_and(|b| matches!(b, b'/' | b'\\'))
        || (name.len() >= 2 && name[0].is_ascii_alphabetic() && name[1] == b':')
        || name
            .split(|b| matches!(b, b'/' | b'\\'))
            .any(|p| p == b"..")
    {
        return Err(Error::UnsafePath("unsafe archive path"));
    }
    if name
        .split(|b| matches!(b, b'/' | b'\\'))
        .all(|p| p.is_empty() || p == b".")
    {
        return Err(Error::InvalidArgument("empty archive path"));
    }
    Ok(())
}

/// Explicit source encoding for legacy names without a Unicode representation.
/// These mappings are locale independent and shared by every binding.
/// The CJK encodings and detection require the `cjk-names` feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LegacyNameEncoding {
    Cp437,
    Cp850,
    Cp852,
    Cp866,
    Windows1251,
    Windows1252,
    Utf8,
    Cp932,
    Cp936,
    Cp949,
    Cp950,
    /// Resolve using the archive's legacy names before decoding.
    ///
    /// Detection also considers CP437, CP850, and CP852 when all non-ASCII
    /// legacy names are from RAR 1.3/1.4 or have MS-DOS, OS/2, or Windows hosts
    /// in RAR 1.5 through 4.x. The result is inconclusive if equally plausible
    /// DOS pages give different names. Short DOS names can still be misread.
    /// Set the source code page explicitly when known.
    Detect,
}

const UNRESOLVED_DETECT: Error =
    Error::InvalidArgument("resolve Detect with Archive::detect_legacy_name_encoding first");
const UNDEFINED_LEGACY_NAME_BYTE: &str = "undefined byte in selected legacy name encoding";

#[cfg(not(feature = "cjk-names"))]
const CJK_NAMES_DISABLED: Error = Error::FeatureDisabled {
    feature: "cjk-names",
};

impl std::str::FromStr for LegacyNameEncoding {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self> {
        let encoding = match value.to_ascii_lowercase().as_str() {
            "cp437" => Self::Cp437,
            "cp850" => Self::Cp850,
            "cp852" => Self::Cp852,
            "cp866" => Self::Cp866,
            "cp1251" | "windows-1251" => Self::Windows1251,
            "cp1252" | "windows-1252" => Self::Windows1252,
            "utf8" | "utf-8" => Self::Utf8,
            "cp932" | "shift_jis" | "shift-jis" | "sjis" | "windows-31j" => Self::Cp932,
            "cp936" | "gbk" => Self::Cp936,
            "cp949" | "euc-kr" | "uhc" => Self::Cp949,
            "cp950" | "big5" => Self::Cp950,
            "detect" | "auto" => Self::Detect,
            _ => {
                return Err(Error::InvalidArgument(concat!(
                    "unsupported legacy name encoding (use cp437, cp850, cp852, cp866, ",
                    "windows-1251, windows-1252, utf-8, cp932, cp936, cp949, cp950 or detect)"
                )));
            }
        };
        #[cfg(not(feature = "cjk-names"))]
        if matches!(
            encoding,
            Self::Cp932 | Self::Cp936 | Self::Cp949 | Self::Cp950 | Self::Detect
        ) {
            return Err(CJK_NAMES_DISABLED);
        }
        Ok(encoding)
    }
}

impl LegacyNameEncoding {
    /// The canonical spelling accepted by the read options.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cp437 => "cp437",
            Self::Cp850 => "cp850",
            Self::Cp852 => "cp852",
            Self::Cp866 => "cp866",
            Self::Windows1251 => "windows-1251",
            Self::Windows1252 => "windows-1252",
            Self::Utf8 => "utf-8",
            Self::Cp932 => "cp932",
            Self::Cp936 => "cp936",
            Self::Cp949 => "cp949",
            Self::Cp950 => "cp950",
            Self::Detect => "detect",
        }
    }

    /// Strict decoding: undefined bytes never become replacement characters.
    pub fn decode(self, name: &[u8]) -> Result<String> {
        let table = match self {
            Self::Detect => return Err(UNRESOLVED_DETECT),
            Self::Utf8 => {
                return std::str::from_utf8(name)
                    .map(str::to_owned)
                    .map_err(|_| Error::InvalidArgument("legacy name is not valid UTF-8"));
            }
            Self::Cp437 => &CP437,
            Self::Cp850 => &CP850,
            Self::Cp852 => &CP852,
            Self::Cp866 => &CP866,
            Self::Windows1251 => &CP1251,
            Self::Windows1252 => &CP1252,
            #[cfg(feature = "cjk-names")]
            Self::Cp932 => return decode_cjk(name, encoding_rs::SHIFT_JIS),
            #[cfg(feature = "cjk-names")]
            Self::Cp936 => return decode_cjk(name, encoding_rs::GBK),
            #[cfg(feature = "cjk-names")]
            Self::Cp949 => return decode_cjk(name, encoding_rs::EUC_KR),
            #[cfg(feature = "cjk-names")]
            Self::Cp950 => return decode_cjk(name, encoding_rs::BIG5),
            #[cfg(not(feature = "cjk-names"))]
            Self::Cp932 | Self::Cp936 | Self::Cp949 | Self::Cp950 => {
                return Err(CJK_NAMES_DISABLED)
            }
        };
        name.iter()
            .map(|&byte| {
                if byte < 128 {
                    Ok(char::from(byte))
                } else {
                    char::from_u32(u32::from(table[usize::from(byte - 128)]))
                        .ok_or(Error::InvalidArgument(UNDEFINED_LEGACY_NAME_BYTE))
                }
            })
            .collect()
    }
}

#[cfg(feature = "cjk-names")]
fn decode_cjk(name: &[u8], encoding: &'static encoding_rs::Encoding) -> Result<String> {
    encoding
        .decode_without_bom_handling_and_without_replacement(name)
        .map(Cow::into_owned)
        .ok_or(Error::InvalidArgument(UNDEFINED_LEGACY_NAME_BYTE))
}

/// Interpret a legacy name without changing its stored identity. When `unicode`
/// is true or no encoding is set, returns the existing bytes.
/// Resolve [`LegacyNameEncoding::Detect`] before calling this function.
pub fn decoded_name(
    name: &[u8],
    unicode: bool,
    encoding: Option<LegacyNameEncoding>,
) -> Result<Cow<'_, [u8]>> {
    match encoding {
        Some(LegacyNameEncoding::Detect) => Err(UNRESOLVED_DETECT),
        Some(encoding) if !unicode => encoding
            .decode(name)
            .map(|text| Cow::Owned(text.into_bytes()))
            .map_err(|error| error.at_entry(name.to_vec(), "decoding legacy filename")),
        _ => Ok(Cow::Borrowed(name)),
    }
}

#[cfg(not(feature = "cjk-names"))]
pub(crate) fn detect_legacy_name_encoding<'a>(
    _archives: impl Iterator<Item = &'a crate::ParsedFile> + Clone,
) -> Option<LegacyNameEncoding> {
    None
}

#[cfg(feature = "cjk-names")]
pub(crate) fn detect_legacy_name_encoding<'a>(
    archives: impl Iterator<Item = &'a crate::ParsedFile> + Clone,
) -> Option<LegacyNameEncoding> {
    use encoding_rs::*;
    use LegacyNameEncoding::*;

    let members = archives
        .flat_map(crate::ParsedFile::member_refs)
        .filter(|member| !member.name_is_unicode() && !member.name_bytes().is_ascii());
    let names = members.clone().map(crate::ArchiveMemberRef::name_bytes);
    let mut non_ascii = names.clone();
    let mut detector = chardetng::EncodingDetector::new(chardetng::Iso2022JpDetection::Allow);
    detector.feed(non_ascii.next()?, false);
    for name in non_ascii {
        // NUL cannot occur in a valid member path.
        detector.feed(b"\0", false);
        detector.feed(name, false);
    }
    detector.feed(b"", true);
    let guess = match detector.guess(None, chardetng::Utf8Detection::Allow) {
        e if e == SHIFT_JIS => Some(Cp932),
        e if e == GBK || e == GB18030 => Some(Cp936),
        e if e == EUC_KR => Some(Cp949),
        e if e == BIG5 => Some(Cp950),
        e if e == UTF_8 => Some(Utf8),
        e if e == WINDOWS_1251 => Some(Windows1251),
        e if e == WINDOWS_1252 => Some(Windows1252),
        e if e == IBM866 => Some(Cp866),
        _ => None,
    };
    // RAR 1.3/1.4 have no host field. In 1.5–4.x, 0 through 2 stand for
    // MS-DOS, OS/2, and Windows.
    let dos_hosts = members.clone().all(|member| match member {
        crate::ArchiveMemberRef::Rar13(_) => true,
        crate::ArchiveMemberRef::Rar15To40(file) => matches!(file.host_os, 0..=2),
        _ => false,
    });
    let guess = guess.filter(|&encoding| {
        names.clone().all(|name| {
            encoding
                .decode(name)
                .is_ok_and(|text| !dos_hosts || encoding == Utf8 || !has_misplaced_non_latin(&text))
        })
    });
    if !dos_hosts || guess.is_some_and(|encoding| encoding != Windows1252) {
        return guess;
    }
    dos_legacy_name_encoding(names, guess)
}

#[cfg(feature = "cjk-names")]
fn dos_legacy_name_encoding<'a>(
    names: impl Iterator<Item = &'a [u8]> + Clone,
    windows_guess: Option<LegacyNameEncoding>,
) -> Option<LegacyNameEncoding> {
    use LegacyNameEncoding::*;

    let mut used = [false; 128];
    for byte in names
        .clone()
        .flatten()
        .copied()
        .filter(|byte| !byte.is_ascii())
    {
        used[usize::from(byte - 128)] = true;
    }
    // The Windows-1252 ligatures Œ and œ can also decode to DOS letters.
    // Require evidence from another high byte to make a DOS guess.
    if used
        .iter()
        .enumerate()
        .all(|(i, &used)| !used || matches!(i + 128, 0x8c | 0x9c))
    {
        return windows_guess;
    }

    let candidates =
        [(Cp437, &CP437), (Cp850, &CP850), (Cp852, &CP852)].map(|(encoding, table)| {
            let (total, unusual) =
                names
                    .clone()
                    .try_fold((0usize, 0usize), |(total, unusual), name| {
                        let unusual_case = dos_name_has_unusual_case(name, table)?;
                        Some((total + 1, unusual + usize::from(unusual_case)))
                    })?;
            // Mixed case is common in filenames. Count it against a page only
            // when it appears in a majority of the non-ASCII names.
            Some((encoding, table, unusual.saturating_sub(total / 2)))
        });
    let Some(best_penalty) = candidates
        .iter()
        .flatten()
        .map(|&(_, _, penalty)| penalty)
        .min()
    else {
        return windows_guess;
    };
    let mut best = candidates
        .into_iter()
        .flatten()
        .filter(|&(_, _, penalty)| penalty == best_penalty);
    let (encoding, first, _) = best.next()?;
    if !best.all(|(_, table, _)| {
        used.iter()
            .enumerate()
            .all(|(i, &used)| !used || first[i] == table[i])
    }) {
        return None;
    }
    if best_penalty != 0 {
        return windows_guess.or(Some(encoding));
    }
    Some(encoding)
}

#[cfg(feature = "cjk-names")]
fn is_latin_letter(ch: char) -> bool {
    ch.is_ascii_alphabetic() || ('\u{00c0}'..='\u{024f}').contains(&ch) && ch.is_alphabetic()
}

#[cfg(feature = "cjk-names")]
fn dos_name_has_unusual_case(name: &[u8], table: &[u16; 128]) -> Option<bool> {
    let mut chars = name
        .iter()
        .map(|&byte| {
            if byte.is_ascii() {
                Some(char::from(byte))
            } else {
                char::from_u32(u32::from(table[usize::from(byte - 128)]))
                    .filter(|&ch| is_latin_letter(ch))
            }
        })
        .peekable();
    let mut previous = '\0';
    let mut unusual = false;
    while let Some(ch) = chars.next() {
        let ch = ch?;
        if !ch.is_ascii() {
            let next = chars.peek().copied().flatten().unwrap_or('\0');
            // Letters within words provide more evidence than bare symbols
            // that happen to map to letters on one page.
            if !is_latin_letter(previous) && !is_latin_letter(next) {
                return None;
            }
            unusual |= ch.is_uppercase() && previous.is_lowercase()
                || ch.is_lowercase() && previous.is_uppercase() && next.is_uppercase();
        }
        previous = ch;
    }
    Some(unusual)
}

#[cfg(feature = "cjk-names")]
fn has_misplaced_non_latin(text: &str) -> bool {
    let mut chars = text.chars().peekable();
    let mut previous_latin = false;
    while let Some(ch) = chars.next() {
        let latin = is_latin_letter(ch);
        if previous_latin
            && !latin
            && !ch.is_ascii()
            && !ch.is_whitespace()
            && !matches!(ch, '’' | '‐' | '‑' | '–' | '—')
            && (matches!(ch, '‚' | '„') || chars.peek().copied().is_some_and(is_latin_letter))
        {
            return true;
        }
        previous_latin = latin;
    }
    false
}

// High-byte mappings from Python's standard-library IBM/Microsoft codec tables.
// ASCII 0..127 is unchanged. 0xD800 marks an undefined code-page byte.
const CP437: [u16; 128] = [
    0x00c7, 0x00fc, 0x00e9, 0x00e2, 0x00e4, 0x00e0, 0x00e5, 0x00e7, 0x00ea, 0x00eb, 0x00e8, 0x00ef,
    0x00ee, 0x00ec, 0x00c4, 0x00c5, 0x00c9, 0x00e6, 0x00c6, 0x00f4, 0x00f6, 0x00f2, 0x00fb, 0x00f9,
    0x00ff, 0x00d6, 0x00dc, 0x00a2, 0x00a3, 0x00a5, 0x20a7, 0x0192, 0x00e1, 0x00ed, 0x00f3, 0x00fa,
    0x00f1, 0x00d1, 0x00aa, 0x00ba, 0x00bf, 0x2310, 0x00ac, 0x00bd, 0x00bc, 0x00a1, 0x00ab, 0x00bb,
    0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x2561, 0x2562, 0x2556, 0x2555, 0x2563, 0x2551, 0x2557,
    0x255d, 0x255c, 0x255b, 0x2510, 0x2514, 0x2534, 0x252c, 0x251c, 0x2500, 0x253c, 0x255e, 0x255f,
    0x255a, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256c, 0x2567, 0x2568, 0x2564, 0x2565, 0x2559,
    0x2558, 0x2552, 0x2553, 0x256b, 0x256a, 0x2518, 0x250c, 0x2588, 0x2584, 0x258c, 0x2590, 0x2580,
    0x03b1, 0x00df, 0x0393, 0x03c0, 0x03a3, 0x03c3, 0x00b5, 0x03c4, 0x03a6, 0x0398, 0x03a9, 0x03b4,
    0x221e, 0x03c6, 0x03b5, 0x2229, 0x2261, 0x00b1, 0x2265, 0x2264, 0x2320, 0x2321, 0x00f7, 0x2248,
    0x00b0, 0x2219, 0x00b7, 0x221a, 0x207f, 0x00b2, 0x25a0, 0x00a0,
];
const CP850: [u16; 128] = [
    0x00c7, 0x00fc, 0x00e9, 0x00e2, 0x00e4, 0x00e0, 0x00e5, 0x00e7, 0x00ea, 0x00eb, 0x00e8, 0x00ef,
    0x00ee, 0x00ec, 0x00c4, 0x00c5, 0x00c9, 0x00e6, 0x00c6, 0x00f4, 0x00f6, 0x00f2, 0x00fb, 0x00f9,
    0x00ff, 0x00d6, 0x00dc, 0x00f8, 0x00a3, 0x00d8, 0x00d7, 0x0192, 0x00e1, 0x00ed, 0x00f3, 0x00fa,
    0x00f1, 0x00d1, 0x00aa, 0x00ba, 0x00bf, 0x00ae, 0x00ac, 0x00bd, 0x00bc, 0x00a1, 0x00ab, 0x00bb,
    0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x00c1, 0x00c2, 0x00c0, 0x00a9, 0x2563, 0x2551, 0x2557,
    0x255d, 0x00a2, 0x00a5, 0x2510, 0x2514, 0x2534, 0x252c, 0x251c, 0x2500, 0x253c, 0x00e3, 0x00c3,
    0x255a, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256c, 0x00a4, 0x00f0, 0x00d0, 0x00ca, 0x00cb,
    0x00c8, 0x0131, 0x00cd, 0x00ce, 0x00cf, 0x2518, 0x250c, 0x2588, 0x2584, 0x00a6, 0x00cc, 0x2580,
    0x00d3, 0x00df, 0x00d4, 0x00d2, 0x00f5, 0x00d5, 0x00b5, 0x00fe, 0x00de, 0x00da, 0x00db, 0x00d9,
    0x00fd, 0x00dd, 0x00af, 0x00b4, 0x00ad, 0x00b1, 0x2017, 0x00be, 0x00b6, 0x00a7, 0x00f7, 0x00b8,
    0x00b0, 0x00a8, 0x00b7, 0x00b9, 0x00b3, 0x00b2, 0x25a0, 0x00a0,
];
const CP852: [u16; 128] = [
    0x00c7, 0x00fc, 0x00e9, 0x00e2, 0x00e4, 0x016f, 0x0107, 0x00e7, 0x0142, 0x00eb, 0x0150, 0x0151,
    0x00ee, 0x0179, 0x00c4, 0x0106, 0x00c9, 0x0139, 0x013a, 0x00f4, 0x00f6, 0x013d, 0x013e, 0x015a,
    0x015b, 0x00d6, 0x00dc, 0x0164, 0x0165, 0x0141, 0x00d7, 0x010d, 0x00e1, 0x00ed, 0x00f3, 0x00fa,
    0x0104, 0x0105, 0x017d, 0x017e, 0x0118, 0x0119, 0x00ac, 0x017a, 0x010c, 0x015f, 0x00ab, 0x00bb,
    0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x00c1, 0x00c2, 0x011a, 0x015e, 0x2563, 0x2551, 0x2557,
    0x255d, 0x017b, 0x017c, 0x2510, 0x2514, 0x2534, 0x252c, 0x251c, 0x2500, 0x253c, 0x0102, 0x0103,
    0x255a, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256c, 0x00a4, 0x0111, 0x0110, 0x010e, 0x00cb,
    0x010f, 0x0147, 0x00cd, 0x00ce, 0x011b, 0x2518, 0x250c, 0x2588, 0x2584, 0x0162, 0x016e, 0x2580,
    0x00d3, 0x00df, 0x00d4, 0x0143, 0x0144, 0x0148, 0x0160, 0x0161, 0x0154, 0x00da, 0x0155, 0x0170,
    0x00fd, 0x00dd, 0x0163, 0x00b4, 0x00ad, 0x02dd, 0x02db, 0x02c7, 0x02d8, 0x00a7, 0x00f7, 0x00b8,
    0x00b0, 0x00a8, 0x02d9, 0x0171, 0x0158, 0x0159, 0x25a0, 0x00a0,
];
const CP866: [u16; 128] = [
    0x0410, 0x0411, 0x0412, 0x0413, 0x0414, 0x0415, 0x0416, 0x0417, 0x0418, 0x0419, 0x041a, 0x041b,
    0x041c, 0x041d, 0x041e, 0x041f, 0x0420, 0x0421, 0x0422, 0x0423, 0x0424, 0x0425, 0x0426, 0x0427,
    0x0428, 0x0429, 0x042a, 0x042b, 0x042c, 0x042d, 0x042e, 0x042f, 0x0430, 0x0431, 0x0432, 0x0433,
    0x0434, 0x0435, 0x0436, 0x0437, 0x0438, 0x0439, 0x043a, 0x043b, 0x043c, 0x043d, 0x043e, 0x043f,
    0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x2561, 0x2562, 0x2556, 0x2555, 0x2563, 0x2551, 0x2557,
    0x255d, 0x255c, 0x255b, 0x2510, 0x2514, 0x2534, 0x252c, 0x251c, 0x2500, 0x253c, 0x255e, 0x255f,
    0x255a, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256c, 0x2567, 0x2568, 0x2564, 0x2565, 0x2559,
    0x2558, 0x2552, 0x2553, 0x256b, 0x256a, 0x2518, 0x250c, 0x2588, 0x2584, 0x258c, 0x2590, 0x2580,
    0x0440, 0x0441, 0x0442, 0x0443, 0x0444, 0x0445, 0x0446, 0x0447, 0x0448, 0x0449, 0x044a, 0x044b,
    0x044c, 0x044d, 0x044e, 0x044f, 0x0401, 0x0451, 0x0404, 0x0454, 0x0407, 0x0457, 0x040e, 0x045e,
    0x00b0, 0x2219, 0x00b7, 0x221a, 0x2116, 0x00a4, 0x25a0, 0x00a0,
];
const CP1251: [u16; 128] = [
    0x0402, 0x0403, 0x201a, 0x0453, 0x201e, 0x2026, 0x2020, 0x2021, 0x20ac, 0x2030, 0x0409, 0x2039,
    0x040a, 0x040c, 0x040b, 0x040f, 0x0452, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014,
    0xd800, 0x2122, 0x0459, 0x203a, 0x045a, 0x045c, 0x045b, 0x045f, 0x00a0, 0x040e, 0x045e, 0x0408,
    0x00a4, 0x0490, 0x00a6, 0x00a7, 0x0401, 0x00a9, 0x0404, 0x00ab, 0x00ac, 0x00ad, 0x00ae, 0x0407,
    0x00b0, 0x00b1, 0x0406, 0x0456, 0x0491, 0x00b5, 0x00b6, 0x00b7, 0x0451, 0x2116, 0x0454, 0x00bb,
    0x0458, 0x0405, 0x0455, 0x0457, 0x0410, 0x0411, 0x0412, 0x0413, 0x0414, 0x0415, 0x0416, 0x0417,
    0x0418, 0x0419, 0x041a, 0x041b, 0x041c, 0x041d, 0x041e, 0x041f, 0x0420, 0x0421, 0x0422, 0x0423,
    0x0424, 0x0425, 0x0426, 0x0427, 0x0428, 0x0429, 0x042a, 0x042b, 0x042c, 0x042d, 0x042e, 0x042f,
    0x0430, 0x0431, 0x0432, 0x0433, 0x0434, 0x0435, 0x0436, 0x0437, 0x0438, 0x0439, 0x043a, 0x043b,
    0x043c, 0x043d, 0x043e, 0x043f, 0x0440, 0x0441, 0x0442, 0x0443, 0x0444, 0x0445, 0x0446, 0x0447,
    0x0448, 0x0449, 0x044a, 0x044b, 0x044c, 0x044d, 0x044e, 0x044f,
];
const CP1252: [u16; 128] = [
    0x20ac, 0xd800, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021, 0x02c6, 0x2030, 0x0160, 0x2039,
    0x0152, 0xd800, 0x017d, 0xd800, 0xd800, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014,
    0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0xd800, 0x017e, 0x0178, 0x00a0, 0x00a1, 0x00a2, 0x00a3,
    0x00a4, 0x00a5, 0x00a6, 0x00a7, 0x00a8, 0x00a9, 0x00aa, 0x00ab, 0x00ac, 0x00ad, 0x00ae, 0x00af,
    0x00b0, 0x00b1, 0x00b2, 0x00b3, 0x00b4, 0x00b5, 0x00b6, 0x00b7, 0x00b8, 0x00b9, 0x00ba, 0x00bb,
    0x00bc, 0x00bd, 0x00be, 0x00bf, 0x00c0, 0x00c1, 0x00c2, 0x00c3, 0x00c4, 0x00c5, 0x00c6, 0x00c7,
    0x00c8, 0x00c9, 0x00ca, 0x00cb, 0x00cc, 0x00cd, 0x00ce, 0x00cf, 0x00d0, 0x00d1, 0x00d2, 0x00d3,
    0x00d4, 0x00d5, 0x00d6, 0x00d7, 0x00d8, 0x00d9, 0x00da, 0x00db, 0x00dc, 0x00dd, 0x00de, 0x00df,
    0x00e0, 0x00e1, 0x00e2, 0x00e3, 0x00e4, 0x00e5, 0x00e6, 0x00e7, 0x00e8, 0x00e9, 0x00ea, 0x00eb,
    0x00ec, 0x00ed, 0x00ee, 0x00ef, 0x00f0, 0x00f1, 0x00f2, 0x00f3, 0x00f4, 0x00f5, 0x00f6, 0x00f7,
    0x00f8, 0x00f9, 0x00fa, 0x00fb, 0x00fc, 0x00fd, 0x00fe, 0x00ff,
];

#[cfg(all(test, windows))]
#[test]
fn windows_native_names_reject_unpaired_surrogates_without_replacement() {
    use std::os::windows::ffi::OsStringExt;
    for units in [&[0xd800][..], &[0xdc00], &[u16::from(b'a'), 0xd800]] {
        let name = OsString::from_wide(units);
        assert_eq!(
            native_bytes(&name),
            Err(Error::InvalidArgument(
                "native filename cannot be represented as Unicode"
            ))
        );
    }
    let paired = OsString::from_wide(&[0xd83d, 0xde00]);
    assert_eq!(native_bytes(&paired).unwrap(), "😀".as_bytes());
}

/// Reject absolute paths, `..`, drive prefixes and NUL bytes without assuming
/// a filename encoding. Destination filesystem representability and RAR5 Unix
/// byte mapping are separate from archive member identity validation.
pub fn validate_entry_name(name: Vec<u8>) -> Result<Vec<u8>> {
    crate::filename::validate_relative(&name)?;
    Ok(name)
}

/// The path a member name denotes below an output directory, or an error if it
/// denotes anywhere else. Backslashes are separators, because that is what a
/// DOS-era writer put in the header. On Unix non-UTF-8 bytes are preserved.
/// This is the legacy path convention, not a RAR5 wire-name decoder.
pub fn entry_relative_path(name: &[u8]) -> Result<std::path::PathBuf> {
    crate::filename::validate_relative(name)?;
    relative_path(name, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsafe_names_are_rewritten_as_the_reference_rewrites_them() {
        let rewritten = |name: &[u8], separator: bool| {
            output_relative_path(name, separator, false, NameRules::ANY)
                .map(|path| path.map(|path| path.to_string_lossy().replace('\\', "/")))
        };
        for separator in [false, true] {
            for (name, expected) in [
                (&b"../escape.txt"[..], Some("escape.txt")),
                (b"a/../../escape.txt", Some("escape.txt")),
                (b"a/../b.txt", Some("b.txt")),
                (b"a/b/../../../c.txt", Some("c.txt")),
                (b"a/../../b/c.txt", Some("b/c.txt")),
                (b"a/.../../b.txt", Some("b.txt")),
                (b"..a/../b.txt", Some("b.txt")),
                (b"./a/../../b.txt", Some("b.txt")),
                (b"./x.txt", Some("x.txt")),
                (b"a/./b.txt", Some("a/b.txt")),
                (b"a//b.txt", Some("a/b.txt")),
                (b"/x.txt", Some("x.txt")),
                (b"//x.txt", Some("x.txt")),
                (b"///x.txt", Some("x.txt")),
                (b"/../x.txt", Some("x.txt")),
                (b"/abs/dir/x.txt", Some("abs/dir/x.txt")),
                (b"//srv/sh/x.txt", Some("x.txt")),
                (b"//srv/x.txt", Some("srv/x.txt")),
                (b".../x.txt", Some("x.txt")),
                (b"..../x.txt", Some("x.txt")),
                (b".../.../x.txt", Some("x.txt")),
                (b"./.../x.txt", Some("x.txt")),
                (b"...", Some("...")),
                (b"a/..../b.txt", Some("a/..../b.txt")),
                (b"a/.../b.txt", Some("a/.../b.txt")),
                (b".a/x.txt", Some(".a/x.txt")),
                (b"..x/y.txt", Some("..x/y.txt")),
                (b"a/..b/c.txt", Some("a/..b/c.txt")),
                (b"with\0nul.txt", Some("with")),
                (b"x\0/../../y", Some("x")),
                (b"../", None),
                (b"x/..", None),
                (b"a/./..", None),
                (b"a/../..", None),
                (b"./", None),
                (b"/", None),
                (b"/..", None),
                (b"..../", None),
                (b"\0lead.txt", None),
            ] {
                let label = String::from_utf8_lossy(name);
                assert_eq!(
                    rewritten(name, separator).unwrap().as_deref(),
                    expected,
                    "{label} separator={separator}"
                );
            }
        }
        for name in [&b"."[..], b"..", b"a/b/", b"x/"] {
            assert!(matches!(rewritten(name, true), Err(Error::UnsafePath(_))));
        }
        assert_eq!(
            output_relative_path(b"a/b/", false, true, NameRules::ANY).unwrap(),
            Some(PathBuf::from("a").join("b"))
        );
        // Legacy names separate on backslashes; a RAR 5 one keeps it as a character.
        assert_eq!(
            rewritten(b"a\\..\\..\\escape.txt", true)
                .unwrap()
                .as_deref(),
            Some("escape.txt")
        );
        assert_eq!(
            rewritten(b"\\\\srv\\sh\\x.txt", true).unwrap().as_deref(),
            Some("x.txt")
        );
        // A Windows build's `Path` reads a drive whatever the rules asked for.
        #[cfg(not(windows))]
        for name in ["C:/w/x.txt", "C:x.txt"] {
            assert_eq!(
                rewritten(name.as_bytes(), true).unwrap().as_deref(),
                Some(name)
            );
        }
    }

    #[test]
    fn windows_rules_rename_what_windows_cannot_create() {
        let rewritten = |name: &[u8], separator: bool| {
            output_relative_path(name, separator, false, NameRules::WINDOWS)
                .map(|path| path.map(|path| path.to_string_lossy().replace('\\', "/")))
        };
        for separator in [false, true] {
            for (name, expected) in [
                (&b"C:/x.txt"[..], Some("C_/x.txt")),
                (b"C:x.txt", Some("C_x.txt")),
                (b"c:/d/x.txt", Some("c_/d/x.txt")),
                (b"1:/x.txt", Some("1_/x.txt")),
                (b"CC:/x.txt", Some("CC_/x.txt")),
                (b"C:", Some("C_")),
                (b"C:.", Some("C__")),
                (b"a/C:/x.txt", Some("a/C_/x.txt")),
                (b"a:b.txt", Some("a_b.txt")),
                (b"d:/e:/f:g.txt", Some("d_/e_/f_g.txt")),
                (b"C:/../x.txt", Some("x.txt")),
                (b"//?/C:/x.txt", Some("x.txt")),
                (b"dot.", Some("dot_")),
                (b"sp ", Some("sp_")),
                (b"x..", Some("x._")),
                (b"x. .", Some("x. _")),
                (b"...", Some(".._")),
                (b"a/...", Some("a/.._")),
                (b"a./b.txt", Some("a_/b.txt")),
                (b"a ./b.txt", Some("a _/b.txt")),
                (b"a/x:..", Some("a/x_._")),
                (b".../x.txt", Some("x.txt")),
                (b"../x.txt", Some("x.txt")),
                (b"a<b>c.txt", Some("a_b_c.txt")),
                (b"a\"b|c.txt", Some("a_b_c.txt")),
                (b"a?b*c.txt", Some("a_b_c.txt")),
                (b"a\x01b\x1fc.txt", Some("a_b_c.txt")),
                (b"a\x7fb.txt", Some("a\x7fb.txt")),
                (b"d?r/x*.txt", Some("d_r/x_.txt")),
                (b"CON", Some("_CON")),
                (b"con", Some("_con")),
                (b"NUL.txt", Some("_NUL.txt")),
                (b"nul.tar.gz", Some("_nul.tar.gz")),
                (b"NUL .txt", Some("_NUL .txt")),
                (b"aux.", Some("_aux_")),
                (b"CON/x.txt", Some("_CON/x.txt")),
                (b"COM1", Some("_COM1")),
                ("LPT³.log".as_bytes(), Some("_LPT³.log")),
                (b"CONIN$", Some("_CONIN$")),
                (b"COM0", Some("COM0")),
                (b"COM10", Some("COM10")),
                (b"NULL", Some("NULL")),
                (b"CONx.txt", Some("CONx.txt")),
                (b"x.CON", Some("x.CON")),
            ] {
                let label = String::from_utf8_lossy(name);
                assert_eq!(
                    rewritten(name, separator).unwrap().as_deref(),
                    expected,
                    "{label} separator={separator}"
                );
            }
        }
        assert_eq!(
            rewritten(b"C:\\x.txt", true).unwrap().as_deref(),
            Some("C_/x.txt")
        );
        assert!(matches!(
            rewritten(b"C:/", false),
            Err(Error::UnsafePath(_))
        ));
    }

    #[test]
    fn legacy_unicode_names_respect_the_header_length_limit() {
        // ASCII fallback plus full UTF-16 units and one command per four
        // units: 20154 characters produce the largest fitting field.
        let name = vec![b'a'; 20_154];
        let encoded = encode_legacy_unicode(&name).unwrap();
        assert_eq!(encoded.len(), 65_503);
        crate::rar15_40::validate_unicode_name(&encoded, &name).unwrap();
        let too_long = vec![b'a'; 20_155];
        assert_eq!(
            encode_legacy_unicode(&too_long),
            Err(Error::InvalidArgument(
                "legacy Unicode filename is too long"
            )),
        );
    }

    #[test]
    fn legacy_unicode_commands_preserve_supplementary_characters_and_group_tails() {
        for name in ["a", "abcd", "abcde", "notes/🦀/é.txt"] {
            let encoded = encode_legacy_unicode(name.as_bytes()).unwrap();
            crate::rar15_40::validate_unicode_name(&encoded, name.as_bytes()).unwrap();
        }
    }

    #[cfg(all(feature = "cjk-names", feature = "write"))]
    fn legacy_archive_with_hosts(names: &[(u8, &[u8])]) -> crate::ParsedFile {
        let mut builder = crate::Builder::new(crate::ArchiveVersion::Rar20).store(true);
        for &(host, name) in names {
            let mode = (host == 3).then_some(0o644);
            builder
                .add_bytes(name.to_vec(), vec![], None, mode)
                .unwrap();
            let id = builder.entry_id(name).unwrap();
            builder.set_legacy_host_os_by_id(id, host).unwrap();
        }
        let archive = crate::ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
        for (member, &(host, name)) in archive.member_refs().zip(names) {
            assert!(
                matches!(member, crate::ArchiveMemberRef::Rar15To40(file) if file.host_os == host)
            );
            assert_eq!(member.name_bytes(), name);
            assert!(!member.name_is_unicode());
        }
        archive
    }

    #[cfg(all(feature = "cjk-names", feature = "write"))]
    #[test]
    fn detects_dos_legacy_filenames_without_choosing_between_readings() {
        use LegacyNameEncoding::*;

        for host in [0, 2] {
            for (raw, result) in [
                (b"M\x81ller.txt".as_slice(), Some((Cp437, "Müller.txt"))),
                (b"caf\x82.txt", Some((Cp437, "café.txt"))),
                (b"p\xfd\xa1loha.txt", Some((Cp852, "příloha.txt"))),
                (b"\x9abersicht.txt", Some((Cp437, "Übersicht.txt"))),
                (b"\x90coles \x85 Gen\x8ave.txt", None),
                (b"\xb5lbum.txt", Some((Cp850, "Álbum.txt"))),
            ] {
                let archive = legacy_archive_with_hosts(&[(host, raw)]);
                let encoding = archive.detect_legacy_name_encoding();
                assert_eq!(
                    encoding,
                    result.map(|(encoding, _)| encoding),
                    "{raw:?} on host {host}"
                );
                if let Some((_, text)) = result {
                    let member = archive.member_refs().next().unwrap();
                    assert_eq!(
                        member.decoded_name(encoding).unwrap().as_ref(),
                        text.as_bytes()
                    );
                }
            }
        }
    }

    #[cfg(all(feature = "cjk-names", feature = "write"))]
    #[test]
    fn dos_legacy_detection_keeps_other_hosts_and_supported_names() {
        use LegacyNameEncoding::*;

        let archive = legacy_archive_with_hosts(&[(3, b"caf\x82.txt"), (2, b"readme.txt")]);
        assert_eq!(archive.detect_legacy_name_encoding(), Some(Windows1252));
        let archive = legacy_archive_with_hosts(&[(2, b"caf\x82.txt"), (3, b"memoir\xe9.txt")]);
        assert_eq!(archive.detect_legacy_name_encoding(), Some(Windows1252));

        for (raw, expected, text) in [
            ("café.txt".as_bytes(), Utf8, "café.txt"),
            (b"C\x9cur.pdf", Windows1252, "Cœur.pdf"),
            (b"r\xe9sum\xe9.txt", Windows1252, "résumé.txt"),
            (b"Rock \x96 Live.mp3", Windows1252, "Rock – Live.mp3"),
            (b"100\x80.txt", Windows1252, "100€.txt"),
            (
                b"\xcf\xf0\xe8\xea\xeb\xfe\xf7\xe5\xed\xe8\xff.txt",
                Windows1251,
                "Приключения.txt",
            ),
            (
                b"\x8f\xe0\xa8\xaa\xab\xee\xe7\xa5\xad\xa8\xef.txt",
                Cp866,
                "Приключения.txt",
            ),
            (b"\x83\x65\x83\x58\x83\x67.txt", Cp932, "テスト.txt"),
        ] {
            let archive = legacy_archive_with_hosts(&[(2, raw)]);
            assert_eq!(
                archive.detect_legacy_name_encoding(),
                Some(expected),
                "{text}"
            );
            assert_eq!(expected.decode(raw).unwrap(), text);
        }
    }

    #[test]
    fn utf8_legacy_decoding_is_strict_for_both_valid_and_invalid_input() {
        for name in ["", "é", "🦀", "a/b"] {
            assert_eq!(
                LegacyNameEncoding::Utf8.decode(name.as_bytes()).unwrap(),
                name
            );
        }
        assert_eq!(
            LegacyNameEncoding::Utf8.decode(&[0xff]),
            Err(Error::InvalidArgument("legacy name is not valid UTF-8")),
        );
    }

    #[test]
    fn native_names_preserve_utf8_and_unix_legacy_bytes_without_replacement() {
        let bytes = "café.txt".as_bytes();
        let borrowed = native_str(bytes).unwrap();
        assert!(std::ptr::eq(
            native_bytes(borrowed).unwrap().as_ptr(),
            bytes.as_ptr()
        ));
        let name = native_string(bytes).unwrap();
        assert_eq!(native_bytes(&name).unwrap(), bytes);
        #[cfg(unix)]
        {
            let bytes = b"caf\xff.txt";
            let name = native_string(bytes).unwrap();
            assert_eq!(native_bytes(&name).unwrap(), bytes);
        }
        #[cfg(not(unix))]
        assert!(native_string(b"caf\xff.txt").is_err());
    }

    #[test]
    fn destination_paths_preserve_selected_separator_policy_and_error_categories() {
        for separator in [false, true] {
            for name in [b"a\0b".as_slice(), b"/root", b"a/../b", b"C:root"] {
                assert!(matches!(
                    relative_path(name, separator),
                    Err(Error::UnsafePath(_))
                ));
            }
            for name in [b"".as_slice(), b".", b"././"] {
                assert_eq!(
                    relative_path(name, separator),
                    Err(Error::InvalidHeader("empty archive path"))
                );
            }
            assert_eq!(
                relative_path(b"./a//./b", separator).unwrap(),
                PathBuf::from("a").join("b")
            );
        }
        assert_eq!(
            relative_path(b"a\\b", true).unwrap(),
            PathBuf::from("a").join("b")
        );
        assert!(relative_path(b"a\\..\\b", true).is_err());
        for name in [b"a/C:/x".as_slice(), b"./C:/x"] {
            assert_eq!(relative_path(name, true).is_err(), cfg!(windows));
        }
        #[cfg(unix)]
        {
            assert_eq!(
                relative_path(b"..\\literal", false).unwrap(),
                PathBuf::from("..\\literal")
            );
            assert_eq!(
                native_bytes(relative_path(b"caf\xff", false).unwrap().as_os_str()).unwrap(),
                b"caf\xff"
            );
        }
        #[cfg(not(unix))]
        assert!(relative_path(b"caf\xff", false).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn destination_paths_refuse_link_components_and_keep_root_selection_separate() {
        let root = crate::scratch::case("shared-destination-policy");
        let target = root.join("target");
        std::fs::create_dir(&target).unwrap();
        std::os::unix::fs::symlink(&target, root.join("link")).unwrap();
        assert_eq!(
            checked_output_path(&root, Path::new("link/file")),
            Err(Error::UnsafePath("unsafe archive path crosses symlink"))
        );
        assert_eq!(
            checked_output_path(&root, Path::new("link")),
            Err(Error::UnsafePath("unsafe archive path crosses symlink"))
        );
        for path in ["../file", "/file", "./file"] {
            assert_eq!(
                checked_output_path(&root, Path::new(path)),
                Err(Error::UnsafePath("unsafe archive path"))
            );
        }
        assert_eq!(
            checked_output_path(&root, Path::new("")),
            Ok(root.to_path_buf())
        );
        assert_eq!(
            checked_output_path(&root.join("link"), Path::new("file")),
            Ok(root.join("link/file"))
        );
        assert_eq!(
            checked_output_path(&root, Path::new("missing/file")),
            Ok(root.join("missing/file"))
        );
    }

    #[test]
    fn relative_names_reject_unsafe_or_empty_paths_in_both_legacy_separator_styles() {
        for name in [
            b"a\0b".as_slice(),
            b"/root",
            b"\\root",
            b"C:\\root",
            b"a/../b",
            b"a\\..\\b",
        ] {
            assert!(
                matches!(validate_relative(name), Err(Error::UnsafePath(_))),
                "{name:?}"
            );
        }
        for name in [b"".as_slice(), b".", b".//.", b".\\.\\"] {
            assert_eq!(
                validate_relative(name),
                Err(Error::InvalidArgument("empty archive path"))
            );
        }
        for name in [
            b"a/b".as_slice(),
            b"a\\b",
            b".//a",
            b"a\\.\\b",
            b"legacy-\xff",
        ] {
            validate_relative(name).unwrap();
        }
        assert!(matches!(decode_rar50(b"plain-name"), Cow::Borrowed(_)));
        assert!(matches!(decode_rar50(b"bad-\xff"), Cow::Borrowed(_)));
    }

    #[test]
    fn rar50_mapping_is_reversible_and_does_not_alias_unicode() {
        let mut bytes: Vec<u8> = (0x80..=0xff).collect();
        bytes.extend_from_slice("/日本語/\u{fffe}\u{e080}".as_bytes());
        for name in [
            bytes.as_slice(),
            "literal-\u{fffe}".as_bytes(),
            b"bad-\xff",
            "\u{e0ff}".as_bytes(),
        ] {
            let encoded = encode_rar50(name);
            assert!(std::str::from_utf8(&encoded).is_ok());
            assert_eq!(decode_rar50(&encoded).as_ref(), name);
        }
        assert_ne!(
            encode_rar50(b"bad-\xff"),
            encode_rar50("bad-\u{fffd}".as_bytes())
        );
        assert!(matches!(
            encode_rar50("cafe\u{301}/日本語".as_bytes()),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn rar50_mapping_accepts_reference_mixed_names_and_marker_positions() {
        for encoded in ["a\u{fffe}\u{e0ff}日本語", "a\u{e0ff}日本語\u{fffe}"] {
            assert_eq!(
                decode_rar50(encoded.as_bytes()).as_ref(),
                b"a\xff\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e"
            );
        }
        // Only high bytes are mapped; lower private-use characters stay Unicode.
        assert_eq!(
            decode_rar50("\u{fffe}\u{e02f}".as_bytes()).as_ref(),
            "\u{e02f}".as_bytes()
        );
    }
}
