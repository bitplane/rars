//! The Mark of the Web: where a file came from, and its stamp on extraction.
//!
//! A file a browser or another internet client saves carries a
//! `Zone.Identifier` alternate data stream saying how Windows should treat it.
//! An archive downloaded from the internet is one: extracting it should carry
//! the stream onto each extracted file, so an executable inside it is still
//! treated as coming from the internet, however it got to the disk. The
//! reference has propagated the stream onto extracted files for years, and
//! since 7.10 has carried only the security zone it names, not the download
//! URLs a browser adds beside it, which are private. This crate's extraction
//! API follows that: [`MarkOfTheWeb::Zone`] is the default, and
//! [`crate::ExtractDirOptions`] can choose more or less of the stream.
//!
//! Alternate data streams exist only on Windows's NTFS. Reading and writing
//! them are compiled out elsewhere, and [`MarkOfTheWeb`] is then a no-op;
//! only the stream's parsing below runs on every platform, so the stamp's
//! shape is tested anywhere.

use std::path::Path;

/// What of the source archive's Mark of the Web is stamped on extracted
/// files, by [`crate::Archive::extract_to_dir`] and
/// [`crate::extract_volumes_to_dir`].
///
/// The stream's security zone is what makes Windows treat a file as coming
/// from the internet; the download URLs stored beside it say where it came
/// from. The default, [`Self::Zone`], carries the zone alone. Off Windows
/// there is no stream and every choice does nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum MarkOfTheWeb {
    /// No `Zone.Identifier` is written to extracted files.
    Off,
    /// The security zone alone: the `ZoneId` of the stream's `[ZoneTransfer]`
    /// section, in the source's own line endings. The default.
    #[default]
    Zone,
    /// The whole `Zone.Identifier` stream is copied, download URLs included.
    Everything,
}

/// A `Zone.Identifier` stream stamped on extracted files, read from the
/// archive once so every stamp carries the same content.
pub(crate) struct Zone {
    /// Only the Windows marking reads it; elsewhere just carrying the type
    /// past [`crate::extract_dir`] is enough.
    #[cfg_attr(not(windows), allow(dead_code))]
    content: Vec<u8>,
}

/// The stream an extraction should stamp, read from the file `archive` reads
/// for `policy`; `None` when the platform has no stream or the archive was
/// read from memory or a reader, and when the policy wants none.
pub(crate) fn source_zone(archive: &crate::Archive, policy: MarkOfTheWeb) -> Option<Zone> {
    if policy == MarkOfTheWeb::Off {
        return None;
    }
    let path = archive.file_source_path()?;
    read_zone(path, policy)
}

#[cfg(windows)]
fn read_zone(path: &Path, policy: MarkOfTheWeb) -> Option<Zone> {
    let mut stream = path.as_os_str().to_os_string();
    stream.push(":Zone.Identifier");
    let content = std::fs::read(&stream).ok()?;
    match policy {
        MarkOfTheWeb::Everything => Some(Zone { content }),
        MarkOfTheWeb::Zone => zone_value(&content).map(|content| Zone { content }),
        MarkOfTheWeb::Off => None,
    }
}

#[cfg(not(windows))]
fn read_zone(_path: &Path, _policy: MarkOfTheWeb) -> Option<Zone> {
    // No alternate data streams to read: the platform cannot have marked the
    // archive, so there is nothing to propagate.
    None
}

/// Stamps `zone` on every regular file `paths` names, as Windows expects of an
/// extraction: files carry the archive's mark, directories and links do not.
/// A file a filesystem cannot mark, such as one on a FAT or exFAT drive with
/// no alternate data streams, is left as it is: the data came out right,
/// which is what the run promised.
///
/// The stamp must land before the extracted files take their archive times:
/// writing the stream is a write to the file, and would move its modification
/// time on.
pub(crate) fn mark<'a>(paths: impl IntoIterator<Item = &'a Path>, zone: &Zone) {
    #[cfg(windows)]
    for path in paths {
        let Ok(metadata) = std::fs::symlink_metadata(path) else {
            continue;
        };
        if metadata.file_type().is_file() {
            write_stream(path, &zone.content);
        }
    }
    #[cfg(not(windows))]
    let _ = (paths, zone);
}

/// Writes `content` to the `Zone.Identifier` stream of `path`. Losing the
/// stream is never an extraction failure: the drive the file landed on may
/// have no alternate data streams.
#[cfg(windows)]
fn write_stream(path: &Path, content: &[u8]) {
    let mut stream = path.as_os_str().to_os_string();
    stream.push(":Zone.Identifier");
    let _ = std::fs::write(stream, content);
}

/// Of a `Zone.Identifier` stream, what carries its zone: a fresh stream
/// holding the `[ZoneTransfer]` section and the `ZoneId` it names, in the
/// source's own line endings. `None` when the stream names no zone to carry.
///
/// Windows reads and writes the stream as text, usually in the system's ANSI
/// code page or UTF-8, and a few tools write UTF-16; the section and value
/// are matched on bytes, which the ANSI forms and UTF-8 both give, so only a
/// UTF-16 stream names no zone.
#[cfg(any(windows, test))]
fn zone_value(content: &[u8]) -> Option<Vec<u8>> {
    let zone_id = zone_id(content)?;
    let ending = if content.windows(2).any(|pair| pair == b"\r\n") {
        &b"\r\n"[..]
    } else {
        &b"\n"[..]
    };
    let mut kept =
        Vec::with_capacity(b"[ZoneTransfer]".len() + ending.len() * 2 + zone_id.len() + 7);
    kept.extend_from_slice(b"[ZoneTransfer]");
    kept.extend_from_slice(ending);
    kept.extend_from_slice(b"ZoneId=");
    kept.extend_from_slice(zone_id);
    kept.extend_from_slice(ending);
    Some(kept)
}

/// The value of the first `ZoneId=` inside the `[ZoneTransfer]` section of a
/// `Zone.Identifier` stream, or `None` when the stream names no zone.
#[cfg(any(windows, test))]
fn zone_id(content: &[u8]) -> Option<&[u8]> {
    let mut transfer = false;
    for line in content.split(|&byte| byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line).trim_ascii();
        if transfer {
            if line.starts_with(b"[") && line.ends_with(b"]") {
                // A later section: the transfer section named no zone.
                return None;
            }
            if let Some(value) = line.strip_prefix(b"ZoneId=") {
                return Some(value);
            }
        } else if line == b"[ZoneTransfer]" {
            transfer = true;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_zone_value_alone_is_kept() {
        let content = b"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.com/in.rar\r\nHostUrl=https://example.com/in.rar\r\n";
        assert_eq!(
            zone_value(content).unwrap(),
            b"[ZoneTransfer]\r\nZoneId=3\r\n"
        );
    }

    #[test]
    fn the_stamp_uses_the_streams_own_line_endings() {
        assert_eq!(
            zone_value(b"[ZoneTransfer]\nZoneId=4\nHostUrl=http://x\n").unwrap(),
            b"[ZoneTransfer]\nZoneId=4\n"
        );
        assert_eq!(
            zone_value(b"[ZoneTransfer]\r\nZoneId=1\r\nHostUrl=http://x\r\n").unwrap(),
            b"[ZoneTransfer]\r\nZoneId=1\r\n"
        );
    }

    #[test]
    fn a_stream_without_a_transfer_section_names_no_zone() {
        assert_eq!(zone_value(b"ZoneId=3\r\n"), None);
        assert_eq!(zone_value(b"[Other]\r\nZoneId=3\r\n"), None);
    }

    #[test]
    fn a_transfer_section_without_a_zone_id_names_none() {
        assert_eq!(
            zone_value(b"[ZoneTransfer]\r\nReferrerUrl=https://x\r\n"),
            None
        );
        assert_eq!(
            zone_value(b"[ZoneTransfer]\r\n[Next]\r\nZoneId=3\r\n"),
            None
        );
    }

    #[test]
    fn a_zone_id_before_the_section_does_not_count() {
        assert_eq!(
            zone_value(b"ZoneId=2\r\n[ZoneTransfer]\r\nZoneId=3\r\n").unwrap(),
            b"[ZoneTransfer]\r\nZoneId=3\r\n"
        );
    }

    #[test]
    fn the_zone_value_survives_surrounding_whitespace() {
        assert_eq!(
            zone_value(b"[ZoneTransfer]\r\n   ZoneId=3   \r\n").unwrap(),
            b"[ZoneTransfer]\r\nZoneId=3\r\n"
        );
    }
}
