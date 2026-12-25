use super::ranges::RangeSet;
use super::{
    Kept, MappedMember, MemberFailure, MemberId, OutputState, Segment, Shared, Source, State,
    Target, VolumeId,
};
use crate::Error;
use std::fs::File;
use std::io;
use std::ops::Range;
use std::sync::Arc;

/// Uninhabited, as nothing is decrypted for ciphertext to be read back from.
pub(super) enum CipherView {}

impl CipherView {
    pub(super) fn reads_from(&self) -> Option<Target> {
        match *self {}
    }
}

impl Shared {
    pub(super) fn key_mark(&self, _output: Target) -> Option<u32> {
        None
    }

    pub(super) fn mark_decrypted(&self, _output: Target, _range: Range<u64>) {}

    pub(super) fn write_encrypted(
        &self,
        target: Target,
        at: u64,
        bytes: &[u8],
        kept: Kept,
        verify: &mut Vec<MemberId>,
    ) -> io::Result<bool> {
        {
            let mut state = self.lock();
            let member = target.0;
            let ended = state.outputs.get(&member).is_some_and(|output| {
                matches!(output.state, OutputState::Failed(_) | OutputState::Done(_))
            });
            if state.is_current(target) && !ended {
                let reason = match &self.password {
                    None => MemberFailure::Password,
                    Some(_) => MemberFailure::Output(Error::FeatureDisabled {
                        feature: "encryption",
                    }),
                };
                state.fail(member, reason);
            }
        }
        self.keep_ciphertext(target, at, bytes, kept, verify)
    }

    pub(super) fn read_encrypted(
        &self,
        view: &CipherView,
        _at: u64,
        _buffer: &mut [u8],
    ) -> io::Result<()> {
        match *view {}
    }
}

impl State {
    pub(super) fn cipher_sources(
        &mut self,
        id: VolumeId,
        segment: &Segment,
        _member: MemberId,
        _at: u64,
    ) -> io::Result<Vec<(Range<u64>, Source)>> {
        self.journal_sources(id, segment.start..segment.start + segment.len)
    }

    pub(super) fn given_up_cipher(
        &self,
        _old: &MappedMember,
        _generation: u64,
        _file: Option<Arc<File>>,
        _written: &RangeSet,
    ) -> Option<Arc<CipherView>> {
        None
    }
}
