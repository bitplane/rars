use crate::read_session::ReadSession;
use crate::{ParsedFile, Result};
use std::fs::File;
use std::io::{Read, Seek};
use std::path::{Path, PathBuf};

/// A source [`Input::Reader`] can hold.
pub trait ReadSeek: Read + Seek + Send {}

impl<T: Read + Seek + Send> ReadSeek for T {}

/// One file of an archive: an archive of its own, or a volume of a set.
#[non_exhaustive]
pub enum Input {
    /// A file, opened again whenever it is read. Only a path can find the
    /// other volumes of its set.
    Path(PathBuf),
    /// A whole file, held in memory.
    Bytes(Vec<u8>),
    /// An open source, read from its start wherever it is positioned. It is
    /// kept until the archive is dropped, and must not change before then. Like a
    /// file, one of an archive that isn't solid may still be cut short after
    /// the members yet to be read, so reading them last to first can free space.
    Reader(Box<dyn ReadSeek>),
    /// From [`Archive::into_input`](crate::Archive::into_input).
    #[doc(hidden)]
    Opened(Box<OpenedFile>),
}

#[doc(hidden)]
pub struct OpenedFile(ParsedFile);

impl OpenedFile {
    pub(crate) fn into_parsed(self) -> ParsedFile {
        self.0
    }
}

impl Input {
    pub fn reader(reader: impl Read + Seek + Send + 'static) -> Self {
        Self::Reader(Box::new(reader))
    }

    /// Takes over a file that was parsed already.
    pub(crate) fn opened(file: ParsedFile) -> Self {
        Self::Opened(Box::new(OpenedFile(file)))
    }

    pub(crate) fn parse(self, session: &mut ReadSession<'_>) -> Result<ParsedFile> {
        match self {
            // It is opened again for each read, perhaps from another directory.
            Self::Path(path) => session.read_path(std::path::absolute(path)?),
            Self::Bytes(bytes) => session.read_owned(bytes),
            Self::Reader(reader) => session.read_reader(reader),
            Self::Opened(file) => Ok(file.0),
        }
    }
}

impl std::fmt::Debug for Input {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Path(path) => f.debug_tuple("Path").field(path).finish(),
            Self::Bytes(bytes) => write!(f, "Bytes({} bytes)", bytes.len()),
            Self::Reader(_) => f.write_str("Reader(..)"),
            Self::Opened(_) => f.write_str("Opened(..)"),
        }
    }
}

impl From<&str> for Input {
    fn from(path: &str) -> Self {
        Self::Path(path.into())
    }
}

impl From<&Path> for Input {
    fn from(path: &Path) -> Self {
        Self::Path(path.into())
    }
}

impl From<PathBuf> for Input {
    fn from(path: PathBuf) -> Self {
        Self::Path(path)
    }
}

impl From<&PathBuf> for Input {
    fn from(path: &PathBuf) -> Self {
        Self::Path(path.clone())
    }
}

impl From<Vec<u8>> for Input {
    fn from(bytes: Vec<u8>) -> Self {
        Self::Bytes(bytes)
    }
}

impl From<File> for Input {
    fn from(file: File) -> Self {
        Self::reader(file)
    }
}

/// What [`Archive::open`](crate::Archive::open) takes: one [`Input`], or a
/// list of a set's volumes in order.
///
/// A `Vec<u8>` is one archive's bytes, and a `Vec<Vec<u8>>` a list of volumes.
#[derive(Debug)]
pub struct Source(pub(super) Vec<Input>);

impl<I: Into<Input>> From<I> for Source {
    fn from(one: I) -> Self {
        Self(vec![one.into()])
    }
}

impl<I: Into<Input>> From<Vec<I>> for Source {
    fn from(volumes: Vec<I>) -> Self {
        Self(volumes.into_iter().map(Into::into).collect())
    }
}

impl<I: Into<Input>, const N: usize> From<[I; N]> for Source {
    fn from(volumes: [I; N]) -> Self {
        Self(volumes.into_iter().map(Into::into).collect())
    }
}

impl<I: Clone + Into<Input>> From<&[I]> for Source {
    fn from(volumes: &[I]) -> Self {
        Self(volumes.iter().cloned().map(Into::into).collect())
    }
}
