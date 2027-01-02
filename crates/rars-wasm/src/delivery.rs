use crate::{callbacks, set_error_field};
use rars_rs::filename::{LegacyNameEncoding, NameRules};
use rars_rs::output_links::{self, OutputTree};
use rars_rs::{
    output_modes, ArchiveFamily, ArchiveMember, Error, ExtractedEntryMeta, ExtractedLink,
    ExtractionDecision, MemberSink, Result, SymlinkPolicy,
};
use std::cell::RefCell;
use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use wasm_bindgen::prelude::*;

/// The member being read.
enum Member {
    /// The worker is given it once it has verified.
    Opened {
        deliver: js_sys::Function,
        entry: js_sys::Object,
        bytes: Rc<RefCell<Vec<u8>>>,
    },
    /// Its name can't be used. It is decoded all the same, as a solid archive's later members
    /// need it.
    Refused(Error),
}

thread_local! {
    // Here and not in the sink, as what hears of a failure can't reach that.
    static READING: RefCell<Option<Member>> = const { RefCell::new(None) };
}

fn take_reading() -> Option<Member> {
    READING.with(|slot| slot.borrow_mut().take())
}

/// Ends the member being read, if there is one, as one that failed.
pub(crate) fn failed(keep: bool) -> Result<()> {
    match take_reading() {
        Some(Member::Opened {
            deliver,
            entry,
            bytes,
        }) if keep => {
            set_error_field(&entry, "broken", &true.into());
            hand_over_bytes(&deliver, &entry, &bytes)
        }
        _ => Ok(()),
    }
}

/// `error`, unless the member that failed with it had been refused for its name already.
pub(crate) fn cause(error: Error) -> Error {
    READING.with(|slot| match &*slot.borrow() {
        Some(Member::Refused(refused)) if !error.ends_extraction() => refused.clone(),
        _ => error,
    })
}

/// Lets go of a member whose failure ended the call.
pub(crate) fn clear() {
    take_reading();
}

fn hand_over_bytes(
    deliver: &js_sys::Function,
    entry: &JsValue,
    bytes: &RefCell<Vec<u8>>,
) -> Result<()> {
    let bytes = js_sys::Uint8Array::from(bytes.borrow().as_slice());
    hand_over(deliver, entry, &bytes)
}

fn hand_over(deliver: &js_sys::Function, entry: &JsValue, bytes: &JsValue) -> Result<()> {
    let Err(thrown) = deliver.call2(&JsValue::NULL, entry, bytes) else {
        return Ok(());
    };
    let field = |name: &str| js_sys::Reflect::get(&thrown, &name.into()).unwrap_or_default();
    // Something wrong with this member, where the next may do. The last three codes are a file
    // system refusing its name, as `Error::ends_extraction` has it.
    let refused = matches!(
        field("code").as_string().as_deref(),
        Some("INVALID_ARCHIVE" | "UNSAFE_ENTRY_NAME" | "ENAMETOOLONG" | "EILSEQ" | "EINVAL")
    ) || field("refusedSymlink").is_truthy();
    if !refused {
        return Err(callbacks::raise(thrown));
    }
    callbacks::keep(thrown);
    Err(Error::InvalidArgument("the output was refused"))
}

/// Hands each member on to the worker, which writes it.
pub(crate) struct Delivery {
    pub(crate) deliver: js_sys::Function,
    pub(crate) tree: JsTree,
    pub(crate) family: ArchiveFamily,
    pub(crate) encoding: Option<LegacyNameEncoding>,
    pub(crate) rules: NameRules,
    pub(crate) flatten: bool,
    pub(crate) symlinks: SymlinkPolicy,
    /// By stored path.
    pub(crate) skipped_symlinks: HashSet<String>,
}

struct Described {
    entry: js_sys::Object,
    stored: String,
    path: String,
}

impl Delivery {
    /// None for a member whose name leaves nothing to write it under.
    fn describe(&self, meta: &ExtractedEntryMeta) -> Result<Option<Described>> {
        let output = rars_rs::extract_engine::member_output_path(
            meta,
            self.family,
            self.encoding,
            self.rules,
        )?;
        let Some((_, stored)) = output else {
            return Ok(None);
        };
        let path = if self.flatten {
            slash_path(&rars_rs::output_staging::flat_relative(&stored))
        } else {
            slash_path(&stored)
        };
        let stored = slash_path(&stored);
        let entry = js_sys::Object::new();
        set_error_field(&entry, "path", &path.as_str().into());
        set_error_field(&entry, "stored", &stored.as_str().into());
        set_error_field(&entry, "isDirectory", &meta.is_directory.into());
        if let Some(time) = meta.modified {
            let seconds = time.unix_seconds() as f64 + f64::from(time.nanoseconds()) / 1e9;
            set_error_field(&entry, "mtime", &seconds.into());
        }
        if let Some(mode) = output_modes::restored_mode(meta) {
            set_error_field(&entry, "mode", &mode.into());
            let early = !output_modes::waits_for_end(mode);
            set_error_field(&entry, "modeEarly", &early.into());
        }
        Ok(Some(Described {
            entry,
            stored,
            path,
        }))
    }

    /// Where a link at `path` is to point, or None to leave it out.
    fn link_target(
        &self,
        meta: &ExtractedEntryMeta,
        link: ExtractedLink<'_>,
        path: &str,
    ) -> Result<Option<PathBuf>> {
        let (root, path) = (Path::new(""), Path::new(path));
        let target = output_links::link_target_in(
            &self.tree,
            root,
            path,
            meta,
            link,
            self.family,
            self.flatten,
            self.rules,
        )?;
        if self.symlinks == SymlinkPolicy::All {
            return Ok(target
                .or_else(|| output_links::stored_symlink_target(link, self.family, self.rules)));
        }
        let (Some(target), ExtractedLink::HardLink { .. }) = (&target, link) else {
            return Ok(target);
        };
        // Linked to a symlink, it is that symlink in another directory.
        let inside = match self.tree.read_created_link(target)? {
            Some(points_at) => {
                output_links::hard_linked_symlink_stays_inside(&self.tree, root, path, &points_at)?
            }
            None => true,
        };
        Ok(inside.then(|| target.clone()))
    }
}

impl MemberSink for Delivery {
    fn member(&mut self, member: &ArchiveMember) -> Result<ExtractionDecision> {
        let mut writer: Box<dyn io::Write> = Box::new(io::sink());
        let reading = match self.describe(&output_links::member_meta(member)) {
            Ok(Some(Described { entry, .. })) => {
                let bytes = Rc::new(RefCell::new(Vec::new()));
                writer = Box::new(SharedBytes(Rc::clone(&bytes)));
                let deliver = self.deliver.clone();
                Some(Member::Opened {
                    deliver,
                    entry,
                    bytes,
                })
            }
            Ok(None) => None,
            // An error from here would end the call, and one from `finished` is the member's own.
            Err(error) => Some(Member::Refused(
                error.at_entry(member.meta.name.clone(), "extracting"),
            )),
        };
        READING.with(|slot| *slot.borrow_mut() = reading);
        Ok(ExtractionDecision::Extract(writer))
    }

    fn link(&mut self, member: &ArchiveMember, link: ExtractedLink<'_>) -> Result<()> {
        let meta = output_links::member_meta(member);
        let Some(Described {
            entry,
            stored,
            path,
        }) = self.describe(&meta)?
        else {
            return Ok(());
        };
        if self.symlinks == SymlinkPolicy::Skip && link.is_symlink() {
            self.skipped_symlinks.insert(stored);
            return Ok(());
        }
        let target = self.link_target(&meta, link, &path)?;
        // A kind this build doesn't know is skipped like an unsafe one.
        let kind = match link {
            ExtractedLink::Symlink { directory, .. }
            | ExtractedLink::WindowsSymlink { directory, .. } => Some(("symlink", directory)),
            ExtractedLink::Junction { .. } => Some(("junction", true)),
            ExtractedLink::HardLink { .. } => Some(("hardlink", false)),
            ExtractedLink::FileCopy { .. } => Some(("copy", false)),
            _ => None,
        };
        let links_to_skipped = !link.is_symlink()
            && target
                .as_ref()
                .is_some_and(|target| self.skipped_symlinks.contains(&slash_path(target)));
        if links_to_skipped {
            return Err(Error::InvalidArgument(
                "hard link or file copy target is a symbolic link left out",
            ));
        }
        match target.zip(kind) {
            Some((target, (kind, directory))) => {
                let detail = js_sys::Object::new();
                set_error_field(&detail, "kind", &kind.into());
                set_error_field(&detail, "target", &slash_path(&target).into());
                set_error_field(&detail, "directory", &directory.into());
                set_error_field(&entry, "link", &detail);
            }
            None => {
                set_error_field(&entry, "skipped", &true.into());
                let raw = String::from_utf8_lossy(link.target()).into_owned();
                set_error_field(&entry, "target", &raw.into());
            }
        }
        hand_over(&self.deliver, &entry, &JsValue::UNDEFINED)
    }

    fn finished(&mut self, _: &ArchiveMember) -> Result<()> {
        match take_reading() {
            Some(Member::Opened {
                deliver,
                entry,
                bytes,
            }) => hand_over_bytes(&deliver, &entry, &bytes),
            Some(Member::Refused(refused)) => Err(refused),
            None => Ok(()),
        }
    }
}

/// Collects one member's bytes for `extractEach`.
struct SharedBytes(Rc<RefCell<Vec<u8>>>);

impl io::Write for SharedBytes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The output directory as the Node worker sees it, for the link containment check.
pub(crate) struct JsTree(pub(crate) js_sys::Function);

impl JsTree {
    fn ask(&self, path: &Path, stored: bool) -> io::Result<Option<PathBuf>> {
        let answer = self
            .0
            .call2(&JsValue::NULL, &slash_path(path).into(), &stored.into())
            .map_err(|thrown| {
                callbacks::keep(thrown);
                io::Error::other("reading a link in the output directory failed")
            })?;
        Ok(answer.as_string().map(PathBuf::from))
    }

    /// The target of the symlink made for the member stored as `stored`, wherever it was put.
    fn read_created_link(&self, stored: &Path) -> io::Result<Option<PathBuf>> {
        self.ask(stored, true)
    }
}

impl OutputTree for JsTree {
    fn read_link(&self, path: &Path) -> io::Result<Option<PathBuf>> {
        self.ask(path, false)
    }
}

/// A relative path as `/`-separated text, the form the worker joins onto its directory.
/// An absolute path, as an `all` link's target may be, keeps its one leading `/`.
fn slash_path(path: &Path) -> String {
    let mut slashed = String::new();
    for part in path.components() {
        if part == std::path::Component::RootDir {
            slashed.push('/');
            continue;
        }
        if !slashed.is_empty() && !slashed.ends_with('/') {
            slashed.push('/');
        }
        slashed.push_str(&part.as_os_str().to_string_lossy());
    }
    slashed
}
