use super::files::{read_at, remove_dir_if_present, remove_if_present};
use super::{
    Failure, MappedEvent, MappedMember, MemberFailure, OutputState, Shared, State, VolumeId,
    COPY_CHUNK,
};
use crate::extract_engine::ExtractedOutput;
use crate::output_staging::FileIdentity;
use crate::Error;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

impl Shared {
    // Makes the links waiting to be made, outside the state's lock, as reading them takes it.
    // `read` gives the volumes they are in, in set order, from those the map placed.
    pub(super) fn link_if(
        shared: &Arc<Self>,
        due: impl Fn(&State) -> bool,
        read: impl FnOnce(Vec<VolumeId>) -> crate::Result<Vec<(VolumeId, crate::Archive)>>,
    ) -> crate::Result<()> {
        if !due(&shared.lock()) {
            return Ok(());
        }
        let _linking = shared
            .linking
            .lock()
            .expect("mapped extraction lock poisoned");
        let (links, volumes) = {
            let state = shared.lock();
            if !due(&state) {
                return Ok(());
            }
            let links: Vec<MappedMember> = state
                .outputs
                .known
                .iter()
                .filter(|member| state.outputs.is(member.id, &OutputState::Linking))
                .cloned()
                .collect();
            let volumes = (0..state.volumes.len())
                .map(VolumeId::from_index)
                .filter(|&id| state.map.position(id).is_some())
                .collect();
            (links, volumes)
        };
        let (ids, archives): (Vec<_>, Vec<_>) = read(volumes)?.into_iter().unzip();
        for link in links {
            let made = shared.make_link(&link, &ids, &archives);
            let mut state = shared.lock();
            let event = match made {
                Ok(path) => {
                    state.done(link.id, path.clone());
                    path.map(|path| MappedEvent::MemberVerified {
                        member: link.id,
                        path,
                    })
                }
                Err(error) => {
                    state.outputs.by_member.entry(link.id).or_default().state =
                        OutputState::Failed(Failure::Unplaced);
                    Some(MappedEvent::MemberFailed {
                        member: link.id,
                        reason: MemberFailure::Output(error),
                    })
                }
            };
            state.events.extend(event);
        }
        Ok(())
    }

    // Makes `link` as extraction to a directory does; `None` when that leaves it out.
    fn make_link(
        &self,
        link: &MappedMember,
        ids: &[VolumeId],
        archives: &[crate::Archive],
    ) -> crate::Result<Option<PathBuf>> {
        let (made, ordinal, stored, scratch) = {
            let state = self.lock();
            if state.gives_way(link)? {
                return Ok(None);
            }
            // The map parses a volume's headers in order, so its members are the archive's.
            let ordinal = state
                .outputs
                .known
                .iter()
                .filter(|member| {
                    member.id.volume() == link.id.volume()
                        && member.id.header_offset() < link.id.header_offset()
                })
                .count();
            let scratch = state.link_scratch(self, link.id.volume());
            (state.made(), ordinal, state.stored_path(link)?, scratch)
        };
        let volume = ids.iter().position(|&id| id == link.id.volume());
        let run = volume.and_then(|volume| {
            let first_file = archives[volume]
                .members()
                .enumerate()
                .filter(|(_, member)| !member.meta.is_split_before)
                .nth(ordinal)?
                .0;
            Some(crate::volume_extract::VolumeSelection {
                volume,
                first_file,
                members: 1,
            })
        });
        let run = run.ok_or(Error::InvalidHeader("a link's header is gone"))?;
        let extract = |dir: &Path| {
            crate::extract_dir::RestOfSet {
                volumes: archives,
                arriving: &mut std::iter::empty(),
                runs: &[run],
                made: made.clone(),
                link_target: None,
                stage_in: None,
                opening: None,
                placing: None,
                already_there: None,
            }
            .extract_to_dir(dir, &self.extract_options())
            .map(|extracted| extracted.paths.into_iter().next())
        };
        if let Some((name, stored)) = stored {
            self.refuse_reserved(&name, &stored)?;
            let destination = self.link_path(&stored)?;
            // A run that made it before a restart left no word of it but the link itself.
            if fs::symlink_metadata(&destination).is_ok() {
                // One cut off by a crash left what it had made.
                remove_dir_if_present(&scratch)?;
                self.create_at(&scratch, || fs::create_dir(&scratch))?;
                let same =
                    matches!(extract(&scratch), Ok(Some(made)) if same_link(&made, &destination));
                let _ = fs::remove_dir_all(&scratch);
                if same {
                    return Ok(Some(destination));
                }
            }
        }
        extract(&self.out_dir)
    }

    // A link's path on disk, which unlike any other member's may be a symbolic link already.
    pub(super) fn link_path(&self, stored: &Path) -> crate::Result<PathBuf> {
        let parent = stored.parent().filter(|parent| parent != &Path::new(""));
        let parent = match parent {
            Some(parent) => crate::filename::checked_output_path(&self.out_dir, parent)?,
            None => self.out_dir.clone(),
        };
        Ok(parent.join(stored.file_name().unwrap_or_default()))
    }

    // Whether what is where `output` goes is what is `staged` for it, as a run before a restart leaves one the map now stops before.
    pub(super) fn is_from_before(&self, output: &ExtractedOutput, staged: &Path) -> bool {
        let identity = |path: &Path| FileIdentity::of_entry(path).ok();
        let Some(there) = identity(&output.path) else {
            return false;
        };
        // A hard link shares its target's, which may be a mapped member's.
        identity(staged).as_ref() == Some(&there)
            || (!self.lock().has_made(&there) && same_link(staged, &output.path))
    }
}

impl State {
    // Whether a member's output is the file `there`.
    pub(super) fn has_made(&self, there: &FileIdentity) -> bool {
        self.outputs
            .by_member
            .values()
            .any(|output| match &output.state {
                OutputState::Done(Some(path)) => {
                    FileIdentity::of_entry(path).is_ok_and(|made| made == *there)
                }
                _ => false,
            })
    }

    // Whether links wait to be made, and on no other member known whole.
    pub(super) fn links_ready(&self) -> bool {
        let linking = |member: &MappedMember| self.outputs.is(member.id, &OutputState::Linking);
        self.outputs.known.iter().any(linking)
            && self
                .outputs
                .known
                .iter()
                .all(|member| !member.ends || linking(member) || self.outputs.is_done(member.id))
    }

    // Where each member put in place is, by its stored path.
    pub(super) fn made(&self) -> Vec<(PathBuf, PathBuf)> {
        self.outputs
            .known
            .iter()
            .filter_map(|member| {
                let OutputState::Done(Some(path)) = &self.outputs.by_member.get(&member.id)?.state
                else {
                    return None;
                };
                let (_, relative) = self.stored_path(member).ok()??;
                Some((relative, path.clone()))
            })
            .collect()
    }

    // Whether a later member is stored under `link`, which extraction then replaces with a directory.
    fn gives_way(&self, link: &MappedMember) -> crate::Result<bool> {
        let Some((_, path)) = self.stored_path(link)? else {
            return Ok(false);
        };
        let later = self
            .outputs
            .known
            .iter()
            .skip(self.outputs.by_id[&link.id] + 1);
        Ok(later
            .filter_map(|member| Some((member, self.stored_path(member).ok()??.1)))
            .any(|(member, stored)| {
                stored.starts_with(&path) && (member.is_directory || stored != path)
            }))
    }

    pub(super) fn remove_link_data(&mut self) -> io::Result<()> {
        for member in self.outputs.known.iter().filter(|member| member.is_link) {
            if let Some(output) = self.outputs.by_member.get_mut(&member.id) {
                output.file = None;
                if let Some(path) = &output.path {
                    remove_if_present(path)?;
                }
            }
        }
        Ok(())
    }
}

// Whether two entries are one symbolic link's target, or one file's contents.
fn same_link(one: &Path, other: &Path) -> bool {
    match (fs::read_link(one), fs::read_link(other)) {
        (Ok(one), Ok(other)) => return one == other,
        (Err(_), Err(_)) => {}
        _ => return false,
    }
    let same = || -> io::Result<bool> {
        let (one, other) = (File::open(one)?, File::open(other)?);
        let (len, other_len) = (one.metadata()?.len(), other.metadata()?.len());
        if len != other_len || !other.metadata()?.is_file() {
            return Ok(false);
        }
        let mut pos = 0;
        while pos < len {
            let take = (len - pos).min(COPY_CHUNK) as usize;
            let mut chunks = (vec![0; take], vec![0; take]);
            read_at(&one, &mut chunks.0, pos)?;
            read_at(&other, &mut chunks.1, pos)?;
            if chunks.0 != chunks.1 {
                return Ok(false);
            }
            pos += take as u64;
        }
        Ok(true)
    };
    same().unwrap_or(false)
}
