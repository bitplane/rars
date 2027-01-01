//! Where [`crate::ArchiveReader`] parses an archive from, so one match picks the family's parser.

use crate::detect::ArchiveSignature;
use crate::key_cache::KeyCache;
use crate::source::{ArchiveSource, SourceCursor};
use crate::version::ArchiveFamily;
use crate::{ArchiveReadOptions, ParsedFile, Result};
use std::path::Path;
use std::sync::Arc;

pub(crate) enum ParseSource<'i> {
    Borrowed(&'i [u8]),
    Shared(Arc<[u8]>),
    /// A seekable source `len` bytes long, read through `cursor`.
    Reader {
        cursor: SourceCursor,
        len: usize,
        source: ArchiveSource,
    },
    Path(&'i Path),
}

pub(crate) fn parse(
    signature: ArchiveSignature,
    source: ParseSource<'_>,
    options: ArchiveReadOptions<'_>,
    key_cache: Arc<KeyCache>,
) -> Result<ParsedFile> {
    Ok(match signature.family {
        ArchiveFamily::Rar13 => ParsedFile::Rar13(crate::rar13::Archive::parse_source(
            signature, source, options,
        )?),
        ArchiveFamily::Rar15To40 => ParsedFile::Rar15To40(crate::rar15_40::Archive::parse_source(
            signature, source, options, key_cache,
        )?),
        ArchiveFamily::Rar50Plus => ParsedFile::Rar50Plus(crate::rar50::Archive::parse_source(
            signature, source, options, key_cache,
        )?),
    })
}
