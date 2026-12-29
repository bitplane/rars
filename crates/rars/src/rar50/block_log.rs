use crate::codec::rar50::rebuild::BlockRecord;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// What the packed data of an extraction's streamed members can be made again from.
#[derive(Debug, Default)]
pub(crate) struct BlockLog(Mutex<HashMap<LoggedMember, LoggedBlocks>>);

/// A member by its name and where its packed data starts in its first volume.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct LoggedMember {
    pub(crate) name: Vec<u8>,
    pub(crate) data_start: u64,
}

#[derive(Debug, Default)]
pub(crate) struct LoggedBlocks {
    pub(crate) coding_version: u8,
    pub(crate) blocks: Vec<BlockRecord>,
}

impl BlockLog {
    /// Starts `member` over, and returns what takes its records.
    pub(super) fn begin(
        self: &Arc<Self>,
        member: LoggedMember,
        coding_version: u8,
    ) -> impl FnMut(BlockRecord) + Send + 'static {
        let blocks = LoggedBlocks {
            coding_version,
            blocks: Vec::new(),
        };
        self.lock().insert(member.clone(), blocks);
        let log = Arc::clone(self);
        move |record| {
            if let Some(logged) = log.lock().get_mut(&member) {
                logged.blocks.push(record);
            }
        }
    }

    pub(crate) fn take(&self, member: &LoggedMember) -> Option<LoggedBlocks> {
        self.lock().remove(member)
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<LoggedMember, LoggedBlocks>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
