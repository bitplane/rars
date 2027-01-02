//! An independent consumer exercising parsing and sequential decoding.

use rars::{Archive, ArchiveMember, ExtractionDecision};
use std::io;

fn main() -> rars::Result<()> {
    let path = std::env::args_os()
        .nth(1)
        .expect("usage: rars-reader-consumer ARCHIVE");
    let input = std::fs::read(path)?;
    let archive = Archive::open(input)?;
    archive
        .extract_to(|_: &ArchiveMember| Ok(ExtractionDecision::Extract(Box::new(io::sink()))))?;
    Ok(())
}
