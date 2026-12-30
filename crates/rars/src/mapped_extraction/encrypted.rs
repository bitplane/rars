use super::cipher::{CipherIo, Keys, MemberCipher};
use super::files::{read_at, write_all_at};
use super::ledger::Landing;
use super::ranges::RangeSet;
use super::{
    journals_removed, member_pieces, read_sources, Arriving, MappedMember, MemberFailure, MemberId,
    OutputState, Placed, Placing, Segment, Shared, Source, Sources, State, Target, VolumeId,
};
use crate::crc32::crc32;
use crate::volume_map::{MemberEncryption, MemberPart};
use crate::Error;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::ops::Range;
use std::sync::{Arc, Mutex, OnceLock};

// `None` for an output there is no key for, whose member has failed.
pub(super) type Ciphers = HashMap<Target, Option<Arc<Mutex<MemberCipher>>>>;

/// An encrypted member's ciphertext as its output held it at one moment, whatever happens to that output since.
pub(super) struct CipherView {
    member: MappedMember,
    generation: u64,
    // How the output stood when it was given up; `None` reads it as it is now.
    given_up: Option<GivenUp>,
}

struct GivenUp {
    file: Option<Arc<File>>,
    decrypted: Vec<Range<u64>>,
    // By offset in the member's packed data, as the journals hold it.
    kept: Vec<Range<u64>>,
    cipher: OnceLock<Option<MemberCipher>>,
}

impl CipherView {
    /// The output it reads as it is now; `None` for one given up.
    pub(super) fn reads_from(&self) -> Option<Target> {
        let live = self.given_up.is_none();
        live.then_some((self.member.id, self.generation))
    }
}

impl Shared {
    // The cipher state of an encrypted member's output, made when its first data is written.
    fn cipher(&self, output: Target) -> Option<Arc<Mutex<MemberCipher>>> {
        let member = output.0;
        let mut ciphers = self
            .ciphers
            .lock()
            .expect("mapped extraction lock poisoned");
        if let Some(cipher) = ciphers.get(&output) {
            return cipher.clone();
        }
        let (mapped, decrypted) = {
            let state = self.lock();
            let mapped = state.outputs.member(member)?.clone();
            if !state.outputs.is_current(output) {
                return None;
            }
            let decrypted = state
                .outputs
                .by_member
                .get(&member)
                .map(|output| output.written.ranges())
                .unwrap_or_default();
            (mapped, decrypted)
        };
        let cipher = match self.member_keys(&mapped) {
            Ok((keys, iv)) => {
                let cipher = MemberCipher::new(keys, iv, mapped.size, &decrypted);
                Some(Arc::new(Mutex::new(cipher)))
            }
            Err(reason) => {
                let mut state = self.lock();
                if !state.outputs.is_done(member)
                    && !state.outputs.is(member, &OutputState::Looking)
                {
                    state.fail(member, reason);
                }
                None
            }
        };
        ciphers.insert(output, cipher.clone());
        cipher
    }

    fn member_keys(&self, member: &MappedMember) -> Result<(Keys, [u8; 16]), MemberFailure> {
        let Some(password) = &self.password else {
            return Err(MemberFailure::Password);
        };
        let password = password.bytes();
        let failed = |error: Error| match error {
            Error::WrongPasswordOrCorruptData | Error::NeedPassword => MemberFailure::Password,
            error => MemberFailure::Output(error),
        };
        match member.encryption.expect("only encrypted members have keys") {
            MemberEncryption::Rar50 {
                salt,
                kdf_count,
                iv,
                check,
            } => {
                let keys = self.keys.rar50(password, salt, kdf_count).map_err(failed)?;
                if let Some(check) = check {
                    keys.check_password(&check)
                        .map_err(|_| MemberFailure::Password)?;
                }
                let cipher = crate::crypto::rar50::Rar50Cipher::new(keys.key, iv);
                Ok((Keys::Rar50(cipher), iv))
            }
            MemberEncryption::Rar30 { salt } => {
                let cipher = self.keys.rar30(password, salt).map_err(failed)?;
                let iv = cipher.iv();
                Ok((Keys::Rar30(cipher), iv))
            }
        }
    }

    /// What the placed records of `output` have in their CRC32s; `None` without its key.
    pub(super) fn key_mark(&self, output: Target) -> Option<u32> {
        let cipher = self.cipher(output)?;
        let cipher = cipher.lock().expect("mapped extraction lock poisoned");
        Some(cipher.key_mark())
    }

    pub(super) fn mark_decrypted(&self, output: Target, range: Range<u64>) {
        if let Some(cipher) = self.cipher(output) {
            cipher
                .lock()
                .expect("mapped extraction lock poisoned")
                .mark_decrypted(range);
        }
    }

    pub(super) fn write_encrypted(
        &self,
        data: &Arriving,
        verify: &mut Vec<MemberId>,
    ) -> io::Result<bool> {
        let (target, at, bytes) = (data.target, data.at, data.bytes);
        let Some(cipher) = self.cipher(target) else {
            return self.keep_ciphertext(data, verify);
        };
        let member = target.0;
        let mut cipher = cipher.lock().expect("mapped extraction lock poisoned");
        let (parts, output) = {
            let mut state = self.lock();
            if !state.outputs.is_current(target) {
                return Ok(false);
            }
            let parts = state.outputs.parts(member);
            let output = state.output_file(self, member, true)?;
            state.catch_up(&mut cipher, member, &parts, at..at + bytes.len() as u64);
            (parts, output)
        };
        let decrypting = output.is_some();
        let io = MemberIo {
            shared: self,
            to: Placing {
                target,
                parts,
                key_mark: cipher.key_mark(),
            },
            output,
            landing: Some(data.landing),
            placed: RefCell::default(),
        };
        let wrote = cipher.write(&io, at, bytes, data.kept);
        let mut state = self.lock();
        if !state.outputs.is_current(target) {
            return Ok(false);
        }
        if decrypting {
            state.outputs.writer_done(target);
        }
        if wrote.is_err() && decrypting {
            // The cipher has let go of what this went over.
            let ledger = &mut state.volumes[data.volume.index()].ledger;
            ledger.forget_placed(&data.range);
        }
        let decrypted = wrote?;
        if let Some(file) = &io.output {
            state.claim(&io.to, file, &io.placed.take())?;
        }
        let crc = Some(crc32(bytes));
        state.record_encrypted(member, at..at + bytes.len() as u64, crc, &decrypted, verify);
        state.landed(data);
        Ok(true)
    }

    pub(super) fn read_encrypted(
        &self,
        view: &CipherView,
        at: u64,
        buffer: &mut [u8],
    ) -> io::Result<()> {
        let target = (view.member.id, view.generation);
        let io = |output| MemberIo {
            shared: self,
            to: Placing {
                target,
                parts: view.member.parts.clone(),
                key_mark: 0,
            },
            output,
            landing: None,
            placed: RefCell::default(),
        };
        if let Some(given_up) = &view.given_up {
            let cipher = given_up.cipher.get_or_init(|| {
                let (keys, iv) = self.member_keys(&view.member).ok()?;
                let mut cipher = MemberCipher::new(keys, iv, view.member.size, &given_up.decrypted);
                for range in &given_up.kept {
                    cipher.mark_kept(range.clone());
                }
                Some(cipher)
            });
            let cipher = cipher
                .as_ref()
                .ok_or_else(|| io::Error::other("an encrypted member's key is gone"))?;
            return cipher.read(&io(given_up.file.clone()), at, buffer);
        }
        let Some(cipher) = self.cipher(target) else {
            // Without a key the journals have all of it that arrived.
            return io(None).read_kept(at, buffer);
        };
        let mut cipher = cipher.lock().expect("mapped extraction lock poisoned");
        let range = at..at + buffer.len() as u64;
        self.lock()
            .catch_up(&mut cipher, target.0, &view.member.parts, range);
        cipher.read(&io(None), at, buffer)
    }

    // Reads volume bytes `range` from the journal, which has every byte of it. What is held is newer than the output the rest is rebuilt from.
    fn read_journal(&self, id: VolumeId, range: Range<u64>, buffer: &mut [u8]) -> io::Result<()> {
        let sources = self.lock().volumes[id.index()]
            .ledger
            .journaled_sources(range.clone())?;
        read_sources(&sources, range.start, buffer)
    }
}

impl State {
    /// Where the volume bytes of `segment`, at `at` in encrypted `member`, are read back from.
    pub(super) fn cipher_sources(
        &mut self,
        id: VolumeId,
        segment: &Segment,
        member: MemberId,
        at: u64,
    ) -> io::Result<Sources> {
        let range = segment.start..segment.start + segment.len;
        let mut reads = Vec::new();
        let mut view = None;
        for (piece, held) in self.volumes[id.index()].ledger.held_pieces(range.clone()) {
            if held {
                reads.extend(self.journal_sources(id, piece)?);
                continue;
            }
            let view = view.get_or_insert_with(|| {
                Arc::new(CipherView {
                    member: self.outputs.known[self.outputs.by_id[&member]].clone(),
                    generation: self.generation(segment),
                    given_up: None,
                })
            });
            let at = at + (piece.start - range.start);
            reads.push((piece, Source::Cipher(Arc::clone(view), at)));
        }
        Ok(reads)
    }

    // The ciphertext the journals hold of a member with `parts`, by offset in its packed data `within`.
    fn journaled_in(&self, parts: &[MemberPart], within: Range<u64>) -> Vec<Range<u64>> {
        let mut runs = Vec::new();
        for part in parts {
            let from = within.start.max(part.offset);
            let to = within.end.min(part.offset + part.len);
            if from >= to {
                continue;
            }
            let at = |pos: u64| part.volume_offset + (pos - part.offset);
            let ledger = &self.volumes[part.volume.index()].ledger;
            runs.extend(
                ledger
                    .journaled(&(at(from)..at(to)))
                    .into_iter()
                    .map(|run| {
                        let back = |pos: u64| part.offset + (pos - part.volume_offset);
                        back(run.start)..back(run.end)
                    }),
            );
        }
        runs
    }

    // After a restart the journals hold ciphertext a cipher has not been given yet, which work around `range` relies on. An output that was gone has nothing it decrypted before.
    fn catch_up(
        &self,
        cipher: &mut MemberCipher,
        member: MemberId,
        parts: &[MemberPart],
        range: Range<u64>,
    ) {
        let output = self.outputs.by_member.get(&member);
        if output.is_none_or(|output| output.written.is_empty()) {
            cipher.forget_decrypted();
        }
        for run in self.journaled_in(parts, MemberCipher::reach(range)) {
            cipher.mark_kept(run);
        }
    }

    /// The ciphertext of an output being given up, which had `written`; `None` for a plain member.
    pub(super) fn given_up_cipher(
        &self,
        old: &MappedMember,
        generation: u64,
        file: Option<Arc<File>>,
        written: &RangeSet,
    ) -> Option<Arc<CipherView>> {
        old.encryption?;
        let kept = self.journaled_in(&old.parts, 0..u64::MAX);
        Some(Arc::new(CipherView {
            member: old.clone(),
            generation,
            given_up: Some(GivenUp {
                file,
                decrypted: written.ranges(),
                kept,
                cipher: OnceLock::new(),
            }),
        }))
    }
}

// An encrypted member's output, and its ciphertext in the journals, by the volume runs its parts take.
struct MemberIo<'s> {
    shared: &'s Shared,
    to: Placing,
    output: Option<Arc<File>>,
    // What the ciphertext written comes with; nothing is when only reading.
    landing: Option<&'s Landing>,
    placed: RefCell<Vec<Placed>>,
}

impl CipherIo for MemberIo<'_> {
    fn keep(&self, at: u64, bytes: &[u8]) -> io::Result<()> {
        self.shared
            .journal_ciphertext(&self.to.parts, at, bytes, self.landing)
    }

    fn keep_rebuilt(&self, at: u64, bytes: &[u8]) -> io::Result<()> {
        self.shared
            .journal_ciphertext(&self.to.parts, at, bytes, None)
    }

    fn read_kept(&self, at: u64, buffer: &mut [u8]) -> io::Result<()> {
        for (volume, offset, within) in member_pieces(&self.to.parts, at, buffer.len() as u64)? {
            if self.shared.lock().is_released(volume) {
                return Err(journals_removed());
            }
            let range = offset..offset + within.len() as u64;
            self.shared
                .read_journal(volume, range, &mut buffer[within])?;
        }
        Ok(())
    }

    fn end(&self) -> u64 {
        let last = self.to.parts.last();
        last.map_or(0, |part| part.offset + part.len)
    }

    fn read_plain(&self, at: u64, buffer: &mut [u8]) -> io::Result<()> {
        let file = match &self.output {
            Some(file) => Some(Arc::clone(file)),
            None => self.shared.lock().outputs.reader(self.to.target.0)?,
        };
        match file {
            Some(file) => read_at(&file, buffer, at),
            None => {
                buffer.fill(0);
                Ok(())
            }
        }
    }

    fn write_plain(&self, at: u64, bytes: &[u8]) -> io::Result<()> {
        match &self.output {
            Some(file) => {
                write_all_at(file, bytes, at)?;
                let placed = self.to.pieces(at, bytes)?;
                self.placed.borrow_mut().extend(placed);
                Ok(())
            }
            None => Ok(()),
        }
    }
}
