//! `Write` sinks that keep what an extraction writes where the test can read it.

#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

/// Appends to a buffer the test holds another handle to.
pub struct Capture(pub Rc<RefCell<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// [`Capture`] for writers that must be `Send`.
pub struct SyncCapture(pub Arc<Mutex<Vec<u8>>>);

impl Write for SyncCapture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Appends to the buffer for its member's name in a map the test holds, so a
/// member's pieces land together whichever order they arrive in.
pub struct CollectByName(pub Arc<Mutex<BTreeMap<Vec<u8>, Vec<u8>>>>, pub Vec<u8>);

impl Write for CollectByName {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap()
            .entry(self.1.clone())
            .or_default()
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// `(name, data)` for each member opened, in order.
pub type Outputs = Arc<Mutex<Vec<(Vec<u8>, Vec<u8>)>>>;

/// Appends to the last of the outputs the test holds; the opener pushes each
/// member's entry before handing this out.
pub struct CollectLast(pub Outputs);

impl Write for CollectLast {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut outputs = self.0.lock().unwrap();
        outputs.last_mut().unwrap().1.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// An extraction's `open` callback.
pub type Opener<'a, M, E> = dyn FnMut(&M) -> Result<Box<dyn Write>, E> + 'a;

/// Runs an extraction with an opener that captures each member, and returns
/// what was written for each, beside the metadata it was opened with, in the
/// order the members were opened.
pub fn collect<M: Clone, E>(
    extract: impl FnOnce(&mut Opener<'_, M, E>) -> Result<(), E>,
) -> Result<Vec<(M, Vec<u8>)>, E> {
    let entries = RefCell::new(Vec::new());
    extract(&mut |meta: &M| {
        let data = Rc::new(RefCell::new(Vec::new()));
        entries.borrow_mut().push((meta.clone(), Rc::clone(&data)));
        Ok(Box::new(Capture(data)))
    })?;
    Ok(entries
        .into_inner()
        .into_iter()
        .map(|(meta, data)| (meta, data.take()))
        .collect())
}
