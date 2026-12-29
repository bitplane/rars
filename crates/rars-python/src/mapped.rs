use crate::unsafe_code::positional_io::{self, Fault, PositionalIo};
use crate::{enum_member, lock, map_error, MappedWriteError, RarInfo};
use pyo3::exceptions::{PyOSError, PyOverflowError, PyValueError};
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyBytes, PyCapsule, PyType};
use rars_rs::mapped_extraction as core;
use rars_rs::volume_map::{LeftOutReason, MemberId, StopReason, VolumeId};
use std::collections::HashMap;
use std::ffi::OsString;
use std::io;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};

static EVENT_KIND: PyOnceLock<Py<PyType>> = PyOnceLock::new();
static FAILURE_KIND: PyOnceLock<Py<PyType>> = PyOnceLock::new();
static MEMBER_STATE: PyOnceLock<Py<PyType>> = PyOnceLock::new();
static SET_STATE: PyOnceLock<Py<PyType>> = PyOnceLock::new();
static STOP_KIND: PyOnceLock<Py<PyType>> = PyOnceLock::new();
static LEFT_OUT_KIND: PyOnceLock<Py<PyType>> = PyOnceLock::new();

/// 1970 in Windows FILETIME ticks, 100 ns each since 1601.
const FILETIME_UNIX_EPOCH: i128 = 116_444_736_000_000_000;

/// Extracts a volume set of stored members while its volumes arrive.
#[pyclass(frozen, module = "rars")]
pub(crate) struct MappedExtraction {
    extraction: core::MappedExtraction,
    // Held for reading by every call on it but `close` and `extract_rest`, which `close` ends.
    stage: RwLock<Stage>,
    // The same for every call on its volumes.
    closed: Arc<RwLock<bool>>,
    volumes: Arc<Volumes>,
    // Makes the `RarInfo`s of one extraction compare equal across calls.
    identity: Arc<()>,
    indexes: Mutex<HashMap<MemberId, usize>>,
}

type Volumes = Mutex<HashMap<VolumeId, Py<MappedVolume>>>;

#[derive(Clone, Copy, PartialEq, PartialOrd)]
enum Stage {
    Open,
    // A close failed, so another carries on with it.
    Closing,
    Closed,
    Removed,
}

/// One volume of a `MappedExtraction`, written through by offset.
#[pyclass(frozen, module = "rars")]
pub(crate) struct MappedVolume {
    target: Arc<Target>,
}

struct Target {
    volume: core::MappedVolume,
    closed: Arc<RwLock<bool>>,
    // For the volume a failed write names. Weak, as those own this.
    volumes: Weak<Volumes>,
}

#[pyclass(frozen, module = "rars")]
pub(crate) struct MappedStop {
    #[pyo3(get)]
    kind: Py<PyAny>,
    #[pyo3(get)]
    volume: Option<Py<MappedVolume>>,
    #[pyo3(get)]
    offset: Option<u64>,
    #[pyo3(get)]
    name: Option<String>,
    #[pyo3(get)]
    size: Option<u64>,
    #[pyo3(get)]
    headers: Option<u64>,
}

#[pyclass(frozen, module = "rars")]
pub(crate) struct MappedEvent {
    #[pyo3(get)]
    kind: Py<PyAny>,
    #[pyo3(get)]
    member: Option<Py<RarInfo>>,
    #[pyo3(get)]
    path: Option<PathBuf>,
    #[pyo3(get)]
    failure: Option<Py<PyAny>>,
    #[pyo3(get)]
    volume: Option<Py<MappedVolume>>,
    #[pyo3(get)]
    message: Option<String>,
    #[pyo3(get)]
    stop: Option<Py<MappedStop>>,
}

#[pyclass(frozen, module = "rars")]
pub(crate) struct MappedMemberStatus {
    #[pyo3(get)]
    info: Py<RarInfo>,
    #[pyo3(get)]
    written: u64,
    #[pyo3(get)]
    state: Py<PyAny>,
    #[pyo3(get)]
    path: Option<PathBuf>,
    #[pyo3(get)]
    temporary: Option<PathBuf>,
}

#[pyclass(frozen, module = "rars")]
pub(crate) struct MappedRestStatus {
    #[pyo3(get)]
    extracted: usize,
    #[pyo3(get)]
    read: Vec<(Py<MappedVolume>, u64)>,
}

#[pyclass(frozen, module = "rars")]
pub(crate) struct MappedStatus {
    #[pyo3(get)]
    state: Py<PyAny>,
    #[pyo3(get)]
    members: Vec<Py<MappedMemberStatus>>,
    #[pyo3(get)]
    needed: Vec<(Py<MappedVolume>, u64, u64)>,
    #[pyo3(get)]
    stop: Option<Py<MappedStop>>,
    #[pyo3(get)]
    left_out: Vec<(Py<MappedVolume>, Py<PyAny>)>,
    #[pyo3(get)]
    held: u64,
    #[pyo3(get)]
    memory: u64,
    #[pyo3(get)]
    rest: Option<Py<MappedRestStatus>>,
}

fn closed_error() -> PyErr {
    PyValueError::new_err("the mapped extraction is closed")
}

#[pymethods]
impl MappedExtraction {
    #[new]
    #[pyo3(signature = (directory, admin = None, *, password = None, hold_budget = None, restore_times = true, restore_modes = true, keep_journals = false, rebuild_packed = false))]
    #[allow(clippy::too_many_arguments)] // Python keyword arguments.
    fn new(
        py: Python<'_>,
        directory: PathBuf,
        admin: Option<PathBuf>,
        password: Option<&Bound<'_, PyAny>>,
        hold_budget: Option<u64>,
        restore_times: bool,
        restore_modes: bool,
        keep_journals: bool,
        rebuild_packed: bool,
    ) -> PyResult<Self> {
        let password = crate::py_optional_bytes(password)?;
        let extraction = py
            .detach(|| match &password {
                Some(password) => {
                    core::MappedExtraction::with_password(&directory, admin.as_deref(), password)
                }
                None => core::MappedExtraction::new(&directory, admin.as_deref()),
            })
            .map_err(map_error)?;
        if let Some(budget) = hold_budget {
            extraction.set_hold_budget(budget);
        }
        extraction.set_restore_times(restore_times);
        extraction.set_restore_modes(restore_modes);
        extraction.set_keep_journals(keep_journals);
        extraction.set_rebuild_packed(rebuild_packed);
        Ok(Self {
            extraction,
            stage: RwLock::new(Stage::Open),
            closed: Arc::new(RwLock::new(false)),
            volumes: Arc::default(),
            identity: Arc::new(()),
            indexes: Mutex::new(HashMap::new()),
        })
    }

    #[pyo3(signature = (path, name_hint = None, size = None, present = None))]
    fn volume(
        &self,
        py: Python<'_>,
        path: PathBuf,
        name_hint: Option<String>,
        size: Option<u64>,
        present: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<MappedVolume>> {
        let present = present
            .map(|ranges| {
                ranges
                    .try_iter()?
                    .map(|range| {
                        let (offset, length): (u64, u64) = range?.extract()?;
                        offset
                            .checked_add(length)
                            .map(|end| offset..end)
                            .ok_or_else(|| PyValueError::new_err("present range overflows"))
                    })
                    .collect::<PyResult<Vec<Range<u64>>>>()
            })
            .transpose()?;
        let volume = self.with(py, |extraction| {
            extraction.volume(&path, name_hint.as_deref(), size, present.as_deref())
        })?;
        self.volume_object(py, volume.id())
    }

    fn events(&self, py: Python<'_>) -> PyResult<Vec<MappedEvent>> {
        let (events, status) = self.with(py, |extraction| {
            Ok((extraction.events(), extraction.status()))
        })?;
        events
            .into_iter()
            .filter_map(|event| self.event(py, event, &status).transpose())
            .collect()
    }

    fn status(&self, py: Python<'_>) -> PyResult<MappedStatus> {
        let status = self.with(py, |extraction| Ok(extraction.status()))?;
        self.py_status(py, &status)
    }

    fn finish(&self, py: Python<'_>) -> PyResult<MappedStatus> {
        let status = self.with(py, core::MappedExtraction::finish)?;
        self.py_status(py, &status)
    }

    fn extract_rest(&self, py: Python<'_>) -> PyResult<Vec<PathBuf>> {
        // Not held for it, as closing waits for those that hold it and this may wait for bytes.
        self.with(py, |_| Ok(()))?;
        let extracted = py.detach(|| self.extraction.extract_rest());
        Ok(extracted.map_err(map_error)?.paths)
    }

    fn set_hold_budget(&self, py: Python<'_>, hold_budget: u64) -> PyResult<()> {
        self.with(py, |extraction| {
            extraction.set_hold_budget(hold_budget);
            Ok(())
        })
    }

    fn set_rebuild_packed(&self, py: Python<'_>, rebuild_packed: bool) -> PyResult<()> {
        self.with(py, |extraction| {
            extraction.set_rebuild_packed(rebuild_packed);
            Ok(())
        })
    }

    fn infolist(&self, py: Python<'_>) -> PyResult<Vec<RarInfo>> {
        let status = self.with(py, |extraction| Ok(extraction.status()))?;
        Ok(status
            .members
            .iter()
            .map(|member| self.info(member, &status))
            .collect())
    }

    #[pyo3(signature = (remove = false))]
    fn close(&self, py: Python<'_>, remove: bool) -> PyResult<()> {
        py.detach(|| {
            // Waits for volume calls in flight, so none recreates a journal removed here.
            *self.closed.write().unwrap_or_else(PoisonError::into_inner) = true;
            let mut stage = self.stage.write().unwrap_or_else(PoisonError::into_inner);
            let end = if remove {
                Stage::Removed
            } else {
                Stage::Closed
            };
            if *stage < end {
                if *stage == Stage::Open {
                    *stage = Stage::Closing;
                }
                self.extraction.close(remove).map_err(map_error)?;
                *stage = end;
            }
            Ok(())
        })
    }

    fn __enter__(slf: Py<Self>, py: Python<'_>) -> PyResult<Py<Self>> {
        slf.get().with(py, |_| Ok(()))?;
        Ok(slf)
    }

    fn __exit__(
        &self,
        py: Python<'_>,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc: Option<&Bound<'_, PyAny>>,
        _traceback: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<bool> {
        self.close(py, false)?;
        Ok(false)
    }
}

impl MappedExtraction {
    fn with<T: Send>(
        &self,
        py: Python<'_>,
        call: impl FnOnce(&core::MappedExtraction) -> rars_rs::Result<T> + Send,
    ) -> PyResult<T> {
        py.detach(|| {
            let stage = self.stage.read().unwrap_or_else(PoisonError::into_inner);
            (*stage == Stage::Open).then(|| call(&self.extraction).map_err(map_error))
        })
        .unwrap_or_else(|| Err(closed_error()))
    }

    // An event can name a volume `volume` is still adding, so whichever comes first makes its object.
    fn volume_object(&self, py: Python<'_>, id: VolumeId) -> PyResult<Py<MappedVolume>> {
        if let Some(volume) = lock(&self.volumes).get(&id) {
            return Ok(volume.clone_ref(py));
        }
        let made = Py::new(
            py,
            MappedVolume {
                target: Arc::new(Target {
                    volume: self.extraction.handle(id),
                    closed: Arc::clone(&self.closed),
                    volumes: Arc::downgrade(&self.volumes),
                }),
            },
        )?;
        Ok(lock(&self.volumes).entry(id).or_insert(made).clone_ref(py))
    }

    fn info(&self, status: &core::MemberStatus, set: &core::MappedStatus) -> RarInfo {
        let member = &status.member;
        let member_index = {
            let mut indexes = lock(&self.indexes);
            let next = indexes.len();
            *indexes.entry(member.id).or_insert(next)
        };
        let nanoseconds = member
            .meta
            .modified
            .map(rars_rs::Timestamp::unix_nanoseconds);
        let stored_time = member.meta.modified.and_then(|time| {
            u32::try_from(time.unix_seconds())
                .map(rars_rs::StoredTimestamp::UnixSeconds)
                .or_else(|_| {
                    let ticks = time.unix_nanoseconds().div_euclid(100) + FILETIME_UNIX_EPOCH;
                    u64::try_from(ticks).map(rars_rs::StoredTimestamp::Filetime)
                })
                .ok()
        });
        let crc = match member.checksum {
            Some(rars_rs::volume_map::MemberChecksum::Crc32(crc)) => Some(crc),
            _ => None,
        };
        RarInfo {
            member_index,
            archive_identity: Some(Arc::clone(&self.identity)),
            filename: String::from_utf8_lossy(&member.name).into_owned(),
            orig_filename_bytes: member.name.as_slice().into(),
            file_size: member.size,
            compress_size: member.parts.iter().map(|part| part.len).sum(),
            stored_time,
            mtime_ns: nanoseconds,
            atime_ns: None,
            birthtime_ns: None,
            crc,
            host_os: None,
            attr_source: member.meta.attr_source,
            is_encrypted: member.encryption.is_some(),
            is_stored: true,
            is_solid: false,
            is_split_before: false,
            is_split_after: member.parts.len() > 1 || !member.ends,
            family: set.family.unwrap_or(rars_rs::ArchiveFamily::Rar50Plus),
            file_attr: member.meta.file_attr,
            is_directory: member.is_directory,
            is_link: member.is_link,
            is_redirection: member.is_link,
            has_payload: !member.is_directory && !member.is_link,
            volume: status
                .volume_position
                .and_then(|position| usize::try_from(position).ok())
                .unwrap_or(0),
        }
    }

    fn member_info(
        &self,
        py: Python<'_>,
        id: MemberId,
        set: &core::MappedStatus,
    ) -> PyResult<Option<Py<RarInfo>>> {
        set.members
            .iter()
            .find(|status| status.member.id == id)
            .map(|status| Py::new(py, self.info(status, set)))
            .transpose()
    }

    fn event(
        &self,
        py: Python<'_>,
        event: core::MappedEvent,
        set: &core::MappedStatus,
    ) -> PyResult<Option<MappedEvent>> {
        let mut out = MappedEvent {
            kind: py.None(),
            member: None,
            path: None,
            failure: None,
            volume: None,
            message: None,
            stop: None,
        };
        let kind = match event {
            core::MappedEvent::MemberVerified { member, path } => {
                out.member = self.member_info(py, member, set)?;
                out.path = Some(path);
                "member_verified"
            }
            core::MappedEvent::MemberFailed { member, reason } => {
                out.member = self.member_info(py, member, set)?;
                let failure = match reason {
                    core::MemberFailure::Checksum => "checksum",
                    core::MemberFailure::PartChecksum { volume } => {
                        out.volume = Some(self.volume_object(py, volume)?);
                        "part_checksum"
                    }
                    core::MemberFailure::Password => "password",
                    core::MemberFailure::Output(error) => {
                        out.message = Some(error.to_string());
                        "output"
                    }
                    _ => "unknown",
                };
                out.failure =
                    Some(enum_member(py, &FAILURE_KIND, "MemberFailureKind", failure)?.unbind());
                "member_failed"
            }
            core::MappedEvent::Stopped(reason) => {
                out.stop = Some(Py::new(py, self.stop(py, &reason)?)?);
                "stopped"
            }
            core::MappedEvent::Resumed => "resumed",
            // A kind this build does not know says nothing a caller can act on.
            _ => return Ok(None),
        };
        out.kind = enum_member(py, &EVENT_KIND, "MappedEventKind", kind)?.unbind();
        Ok(Some(out))
    }

    fn stop(&self, py: Python<'_>, reason: &StopReason) -> PyResult<MappedStop> {
        let mut stop = MappedStop {
            kind: py.None(),
            volume: None,
            offset: None,
            name: None,
            size: None,
            headers: None,
        };
        let name = |name: &[u8]| Some(String::from_utf8_lossy(name).into_owned());
        let (kind, volume) = match reason {
            StopReason::HeaderChecksum { volume, offset } => {
                stop.offset = Some(*offset);
                ("header_checksum", Some(*volume))
            }
            StopReason::NotStored {
                volume,
                offset,
                name: member,
            } => {
                stop.offset = Some(*offset);
                stop.name = name(member);
                ("not_stored", Some(*volume))
            }
            StopReason::Solid { volume } => ("solid", Some(*volume)),
            StopReason::FileEncryption {
                volume,
                offset,
                name: member,
            } => {
                stop.offset = Some(*offset);
                stop.name = name(member);
                ("file_encryption", Some(*volume))
            }
            StopReason::HeaderEncryption { volume } => ("header_encryption", Some(*volume)),
            StopReason::NoSignature { volume } => ("no_signature", Some(*volume)),
            StopReason::Rar13 { volume } => ("rar13", Some(*volume)),
            StopReason::InvalidHeader { volume, offset } => {
                stop.offset = Some(*offset);
                ("invalid_header", Some(*volume))
            }
            StopReason::VolumeSize {
                volume,
                size,
                headers,
            } => {
                stop.size = Some(*size);
                stop.headers = Some(*headers);
                ("volume_size", Some(*volume))
            }
            _ => ("unknown", None),
        };
        stop.kind = enum_member(py, &STOP_KIND, "MappedStopKind", kind)?.unbind();
        stop.volume = volume
            .map(|volume| self.volume_object(py, volume))
            .transpose()?;
        Ok(stop)
    }

    fn py_status(&self, py: Python<'_>, status: &core::MappedStatus) -> PyResult<MappedStatus> {
        let members = status
            .members
            .iter()
            .map(|member| {
                let (state, path) = match &member.state {
                    core::MemberState::Verified(path) => ("verified", path.clone()),
                    core::MemberState::Failed => ("failed", None),
                    _ => ("writing", None),
                };
                Py::new(
                    py,
                    MappedMemberStatus {
                        info: Py::new(py, self.info(member, status))?,
                        written: member.written,
                        state: enum_member(py, &MEMBER_STATE, "MappedMemberState", state)?.unbind(),
                        path,
                        temporary: member.temporary.clone(),
                    },
                )
            })
            .collect::<PyResult<_>>()?;
        let needed = status
            .needed
            .iter()
            .map(|(volume, range)| {
                let volume = self.volume_object(py, *volume)?;
                Ok((volume, range.start, range.end - range.start))
            })
            .collect::<PyResult<_>>()?;
        let stop = status
            .stop
            .as_ref()
            .map(|reason| Py::new(py, self.stop(py, reason)?))
            .transpose()?;
        let left_out = status
            .left_out
            .iter()
            .map(|(volume, reason)| {
                let kind = match reason {
                    LeftOutReason::NoSignature => "no_signature",
                    LeftOutReason::OtherFormat => "other_format",
                    LeftOutReason::NoPlace => "no_place",
                    _ => "unknown",
                };
                let kind = enum_member(py, &LEFT_OUT_KIND, "LeftOutKind", kind)?.unbind();
                Ok((self.volume_object(py, *volume)?, kind))
            })
            .collect::<PyResult<_>>()?;
        let state = match status.state {
            core::SetState::Complete => "complete",
            core::SetState::NeedsPassword => "needs_password",
            core::SetState::NeedsRepair => "needs_repair",
            core::SetState::Stopped => "stopped",
            core::SetState::Waiting => "waiting",
            core::SetState::Failed => "failed",
            _ => "unknown",
        };
        let rest = status
            .rest
            .as_ref()
            .map(|rest| {
                let read = rest
                    .read
                    .iter()
                    .map(|&(volume, to)| Ok((self.volume_object(py, volume)?, to)))
                    .collect::<PyResult<_>>()?;
                let extracted = rest.extracted;
                Py::new(py, MappedRestStatus { extracted, read })
            })
            .transpose()?;
        Ok(MappedStatus {
            state: enum_member(py, &SET_STATE, "MappedSetState", state)?.unbind(),
            members,
            needed,
            stop,
            left_out,
            held: status.held,
            memory: status.memory,
            rest,
        })
    }
}

#[pymethods]
impl MappedVolume {
    /// A `str`, as `FileWriter.path` is.
    #[getter]
    fn path(&self, py: Python<'_>) -> PyResult<OsString> {
        py.detach(|| self.open(|volume| volume.path().into_os_string()))
    }

    #[getter]
    fn size(&self, py: Python<'_>) -> PyResult<u64> {
        py.detach(|| self.open(core::MappedVolume::size))
    }

    fn set_size(&self, py: Python<'_>, size: u64) -> PyResult<()> {
        py.detach(|| self.open(|volume| volume.set_size(size)))?
            .map_err(map_error)
    }

    fn write(slf: &Bound<'_, Self>, data: &Bound<'_, PyAny>, offset: u64) -> PyResult<usize> {
        let volume = slf.get();
        let write = |bytes: &[u8]| {
            slf.py()
                .detach(|| volume.open(|volume| volume.write_at(offset, bytes)))?
                .map(|()| bytes.len())
                .map_err(|error| Self::write_error(slf, &error))
        };
        // Bytes can't change while the GIL is released; anything else is copied first.
        if let Ok(bytes) = data.cast::<PyBytes>() {
            return write(bytes.as_bytes());
        }
        match crate::py_bytes_like(data)? {
            Some(bytes) => write(&bytes),
            None => Err(pyo3::exceptions::PyTypeError::new_err(format!(
                "data must be bytes-like, not {}",
                crate::type_name(data)
            ))),
        }
    }

    fn read<'py>(
        &self,
        py: Python<'py>,
        offset: u64,
        length: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        if isize::try_from(length).is_err() {
            return Err(PyOverflowError::new_err("length is too large"));
        }
        PyBytes::new_with(py, length, |buffer| {
            py.detach(|| self.open(|volume| volume.read_at(offset, buffer)))?
                .map_err(|error| os_error(&error, &error.to_string()))
        })
    }

    fn received(&self, py: Python<'_>) -> PyResult<Vec<(u64, u64)>> {
        let ranges = py.detach(|| self.open(core::MappedVolume::received))?;
        Ok(ranges
            .into_iter()
            .map(|range| (range.start, range.end - range.start))
            .collect())
    }

    fn rename(&self, py: Python<'_>, path: PathBuf) -> PyResult<()> {
        py.detach(|| self.open(|volume| volume.rename(&path)))?
            .map_err(map_error)
    }

    /// The object stays open, as native code may write through its capsule later.
    fn close(&self, py: Python<'_>) {
        py.detach(|| self.target.open(core::MappedVolume::close));
    }

    fn __rars_positional_io__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyCapsule>> {
        py.detach(|| self.open(|_| ()))?;
        positional_io::capsule(py, &self.target)
    }
}

impl MappedVolume {
    fn open<R>(&self, call: impl FnOnce(&core::MappedVolume) -> R) -> PyResult<R> {
        self.target.open(call).ok_or_else(closed_error)
    }

    fn write_error(slf: &Bound<'_, Self>, error: &core::MappedWriteError) -> PyErr {
        let py = slf.py();
        let target = &slf.get().target;
        let message = target.write_message(error);
        let raised = match error.error.raw_os_error() {
            Some(code) => MappedWriteError::new_err((code, message)),
            None => MappedWriteError::new_err(message),
        };
        let value = raised.value(py);
        let volume = if error.volume == target.volume.id() {
            Some(slf.clone().unbind())
        } else {
            target.volumes.upgrade().and_then(|volumes| {
                let volumes = lock(&volumes);
                volumes
                    .get(&error.volume)
                    .map(|volume| volume.clone_ref(py))
            })
        };
        let range = &error.range;
        let set = value
            .setattr("volume", volume)
            .and_then(|()| value.setattr("offset", range.start))
            .and_then(|()| value.setattr("length", range.end - range.start));
        set.err().unwrap_or(raised)
    }
}

impl PositionalIo for Target {
    fn size(&self) -> Result<u64, Fault> {
        self.open(core::MappedVolume::size).ok_or(Fault::Closed)
    }

    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<(), Fault> {
        self.open(|volume| volume.read_at(offset, buffer))
            .ok_or(Fault::Closed)?
            .map_err(|error| Fault::io(&error, error.to_string()))
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> Result<(), Fault> {
        let Err(error) = self
            .open(|volume| volume.write_at(offset, data))
            .ok_or(Fault::Closed)?
        else {
            return Ok(());
        };
        let message = self.write_message(&error);
        let end = offset.saturating_add(data.len() as u64);
        let own =
            error.volume == self.volume.id() && error.range.start < end && offset < error.range.end;
        Err(if own {
            Fault::io(&error.error, message)
        } else {
            Fault::Held(error.error.raw_os_error().unwrap_or(0), message)
        })
    }
}

impl Target {
    // Holds the extraction open for the call, so closing it waits for calls in flight.
    fn open<R>(&self, call: impl FnOnce(&core::MappedVolume) -> R) -> Option<R> {
        let closed = self.closed.read().unwrap_or_else(PoisonError::into_inner);
        (!*closed).then(|| call(&self.volume))
    }

    // Names the volume, as the range that failed may be of bytes another one held.
    fn write_message(&self, error: &core::MappedWriteError) -> String {
        let path = if error.volume == self.volume.id() {
            Some(self.volume.path())
        } else {
            let other = self.volumes.upgrade().and_then(|volumes| {
                let volumes = lock(&volumes);
                volumes
                    .get(&error.volume)
                    .map(|volume| Arc::clone(&volume.get().target))
            });
            other.map(|target| target.volume.path())
        };
        let name = path.as_deref().and_then(|path| path.file_name());
        let range = &error.range;
        format!(
            "writing bytes {}..{} of {}: {}",
            range.start,
            range.end,
            name.map_or("another volume".into(), |name| name.to_string_lossy()),
            error.error
        )
    }
}

/// An `OSError` subclass chosen by errno, as Python raises for its own I/O.
fn os_error(error: &io::Error, message: &str) -> PyErr {
    match error.raw_os_error() {
        Some(code) => PyOSError::new_err((code, message.to_owned())),
        None => PyOSError::new_err(message.to_owned()),
    }
}
