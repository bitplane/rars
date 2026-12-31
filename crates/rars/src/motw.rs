//! The Mark of the Web: where a file came from, and its stamp on extraction.
//!
//! A file a browser or another internet client saves carries a
//! `Zone.Identifier` alternate data stream saying how Windows should treat it.
//! An archive downloaded from the internet is one: extracting it should carry
//! the stream onto each extracted file, so an executable inside it is still
//! treated as coming from the internet, however it got to the disk. Desktop
//! extractors do so by default, the reference's GUI among them, carrying only
//! the security zone and not the download URLs a browser adds beside it, which
//! are private; command-line extractors, the reference's included, leave it to
//! a switch. This crate's extraction API is the desktop kind:
//! [`MarkOfTheWeb::Zone`] is the default, and [`crate::ExtractDirOptions`]
//! can choose more or less of the stream. Unblocking the archive in Windows
//! deletes its stream, which leaves nothing to carry.
//!
//! macOS has the same idea in the `com.apple.quarantine` extended attribute,
//! which Gatekeeper checks before running what carries it. It is copied as it
//! is under either choice: it holds no download address, only a key to the
//! user's own quarantine database, where the address stays behind.
//!
//! Elsewhere there is neither, and [`MarkOfTheWeb`] is a no-op; only the
//! Windows stream's parsing below runs on every platform, so the stamp's
//! shape is tested anywhere.

use std::path::Path;

/// What of the source archive's Mark of the Web is stamped on extracted
/// files, by [`crate::ParsedFile::extract_to_dir`] and
/// [`crate::extract_volumes_to_dir`].
///
/// The stream's security zone is what makes Windows treat a file as coming
/// from the internet; the download URLs stored beside it say where it came
/// from. The default, [`Self::Zone`], carries the zone alone. On macOS
/// `Zone` and `Everything` both carry the archive's quarantine, directories
/// included; elsewhere every choice does nothing.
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
    /// Only Windows and macOS read it; elsewhere just carrying the type past
    /// the engine is enough.
    #[cfg_attr(not(any(windows, target_vendor = "apple")), allow(dead_code))]
    content: Vec<u8>,
}

/// The stream an extraction should stamp, read from the file `archive` reads
/// for `policy`; `None` when the platform has no stream or the archive was
/// read from memory or a reader, and when the policy wants none.
pub(crate) fn source_zone(archive: &crate::ParsedFile, policy: MarkOfTheWeb) -> Option<Zone> {
    if policy == MarkOfTheWeb::Off {
        return None;
    }
    let path = archive.file_source_path()?;
    read_zone(path, policy)
}

#[cfg(windows)]
fn read_zone(path: &Path, policy: MarkOfTheWeb) -> Option<Zone> {
    let content = std::fs::read(stream_path(path)).ok()?;
    match policy {
        MarkOfTheWeb::Everything => Some(Zone { content }),
        // A stream whose zone can't be read is carried whole: dropping it
        // would leave the extracted files unmarked.
        MarkOfTheWeb::Zone => Some(Zone {
            content: zone_value(&content).unwrap_or(content),
        }),
        MarkOfTheWeb::Off => None,
    }
}

#[cfg(target_vendor = "apple")]
fn read_zone(path: &Path, _policy: MarkOfTheWeb) -> Option<Zone> {
    // Values are a few dozen bytes; one longer than this is no quarantine
    // Gatekeeper wrote.
    let mut content = vec![0; 1024];
    let len = rustix::fs::getxattr(path, QUARANTINE, &mut content[..]).ok()?;
    content.truncate(len);
    Some(Zone { content })
}

#[cfg(not(any(windows, target_vendor = "apple")))]
fn read_zone(_path: &Path, _policy: MarkOfTheWeb) -> Option<Zone> {
    // Nothing on this platform marks a download, so there is nothing to carry.
    None
}

#[cfg(target_vendor = "apple")]
const QUARANTINE: &str = "com.apple.quarantine";

#[cfg(windows)]
fn stream_path(path: &Path) -> std::ffi::OsString {
    let mut stream = path.as_os_str().to_os_string();
    stream.push(":Zone.Identifier");
    stream
}

/// Stamps `zone` on the regular file at `path`, as it is created and before
/// anything is written to it: the file is never anywhere unmarked, even when
/// the run fails later, and writing the stream, itself a write to the file,
/// comes before its time is restored. A file a filesystem cannot mark, such
/// as one on a FAT or exFAT drive, is left as it is: the data still comes out
/// right, which is what the run promised.
pub(crate) fn stamp(path: &Path, zone: &Zone) {
    #[cfg(windows)]
    {
        let _ = std::fs::write(stream_path(path), &zone.content);
    }
    #[cfg(target_vendor = "apple")]
    {
        let _ = rustix::fs::setxattr(
            path,
            QUARANTINE,
            &zone.content,
            rustix::fs::XattrFlags::empty(),
        );
    }
    #[cfg(not(any(windows, target_vendor = "apple")))]
    let _ = (path, zone);
}

/// [`stamp`] through the file's own descriptor, where the platform marks one
/// that way; Windows names its stream by path, so it stamps by path instead.
pub(crate) fn stamp_file(file: &std::fs::File, zone: &Zone) {
    #[cfg(target_vendor = "apple")]
    {
        let _ = rustix::fs::fsetxattr(
            file,
            QUARANTINE,
            &zone.content,
            rustix::fs::XattrFlags::empty(),
        );
    }
    #[cfg(not(target_vendor = "apple"))]
    let _ = (file, zone);
}

/// Carries `source`'s mark, its `Zone.Identifier` stream or quarantine, if it has one, to
/// `destination`, which a copy of its data made without it.
pub(crate) fn carry(source: &Path, destination: &Path) {
    #[cfg(windows)]
    if let Ok(content) = std::fs::read(stream_path(source)) {
        let _ = std::fs::write(stream_path(destination), content);
    }
    #[cfg(target_vendor = "apple")]
    if let Some(zone) = read_zone(source, MarkOfTheWeb::Everything) {
        stamp(destination, &zone);
    }
    #[cfg(not(any(windows, target_vendor = "apple")))]
    let _ = (source, destination);
}

/// Of a `Zone.Identifier` stream, what carries its zone: a fresh stream
/// holding the `[ZoneTransfer]` section and the `ZoneId` it names, in the
/// source's own line endings. `None` when the stream names no zone.
///
/// Windows reads the stream as an INI file, so section and key match without
/// regard to case or the spaces around them. It is written in the ANSI code
/// page or UTF-8, which match on bytes; a UTF-16 stream names no zone here.
#[cfg(any(windows, test))]
fn zone_value(content: &[u8]) -> Option<Vec<u8>> {
    let zone_id = zone_id(content)?;
    let ending = if content.windows(2).any(|pair| pair == b"\r\n") {
        &b"\r\n"[..]
    } else {
        &b"\n"[..]
    };
    Some([b"[ZoneTransfer]", ending, b"ZoneId=", zone_id, ending].concat())
}

/// The value of the first `ZoneId` inside the `[ZoneTransfer]` section of a
/// `Zone.Identifier` stream, or `None` when the stream names no zone.
#[cfg(any(windows, test))]
fn zone_id(content: &[u8]) -> Option<&[u8]> {
    let mut transfer = false;
    for line in content.split(|&byte| byte == b'\n') {
        let line = line.trim_ascii();
        if let Some(section) = line.strip_prefix(b"[").and_then(|l| l.strip_suffix(b"]")) {
            if transfer {
                // A later section: the transfer section named no zone.
                return None;
            }
            transfer = section.trim_ascii().eq_ignore_ascii_case(b"ZoneTransfer");
        } else if transfer {
            let Some(equals) = line.iter().position(|&byte| byte == b'=') else {
                continue;
            };
            let (key, value) = line.split_at(equals);
            if key.trim_ascii().eq_ignore_ascii_case(b"ZoneId") {
                let value = value[1..].trim_ascii();
                if !value.is_empty() {
                    return Some(value);
                }
            }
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
    fn section_and_key_match_as_windows_reads_ini_files() {
        assert_eq!(
            zone_value(b"[zonetransfer]\r\nzoneid = 3\r\n").unwrap(),
            b"[ZoneTransfer]\r\nZoneId=3\r\n"
        );
        assert_eq!(
            zone_value(b"[ ZoneTransfer ]\nZONEID=4\n").unwrap(),
            b"[ZoneTransfer]\nZoneId=4\n"
        );
    }

    #[test]
    fn an_empty_zone_id_names_no_zone() {
        assert_eq!(zone_value(b"[ZoneTransfer]\r\nZoneId=\r\n"), None);
    }

    #[test]
    fn the_zone_value_survives_surrounding_whitespace() {
        assert_eq!(
            zone_value(b"[ZoneTransfer]\r\n   ZoneId=3   \r\n").unwrap(),
            b"[ZoneTransfer]\r\nZoneId=3\r\n"
        );
    }
}
