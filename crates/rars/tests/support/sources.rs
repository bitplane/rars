//! Entry sources that report how much a writer read from them.

#![allow(dead_code)]

use rars::atomic64::AtomicU64;
use rars::EntrySource;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::sync::atomic::Ordering;
use std::sync::Arc;

struct Counting {
    data: Cursor<Vec<u8>>,
    served: Arc<AtomicU64>,
}

impl Read for Counting {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.data.read(buffer)?;
        self.served.fetch_add(read as u64, Ordering::Relaxed);
        Ok(read)
    }
}

impl Seek for Counting {
    fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
        self.data.seek(position)
    }
}

/// A source declaring `len` bytes that serves `data` on every open, and the
/// count of bytes read from it across all opens.
pub fn counted(len: u64, data: Vec<u8>) -> (EntrySource, Arc<AtomicU64>) {
    let served = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&served);
    let source = EntrySource::from_opener(len, move || {
        Ok(Box::new(Counting {
            data: Cursor::new(data.clone()),
            served: Arc::clone(&counter),
        }))
    });
    (source, served)
}
