//! Internal WebAssembly engine for the `@bitplane/rars` worker API.
//!
//! These exports are deliberately low level and live inside package-managed
//! workers. The supported JavaScript surface is the asynchronous TypeScript
//! facade assembled by `scripts/build-npm.sh`; wasm-bindgen classes are not
//! exposed from the npm package.

use rars_rs::filename::LegacyNameEncoding;
use rars_rs::{Archive, ArchiveMember, ArchiveVersion, Builder, ReadOptions, VolumeStart};
use std::path::PathBuf;
use wasm_bindgen::prelude::*;

mod callbacks;
mod delivery;
mod member_errors;
mod progress;

/// RAR 1.3 to 4.x times are local, and only JavaScript knows the zone here. Runs
/// as the module is instantiated.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
#[wasm_bindgen(start)]
fn use_host_time_zone() {
    rars_rs::timestamp::set_local_offset_source(|unix_seconds| {
        let date = js_sys::Date::new(&JsValue::from_f64(unix_seconds as f64 * 1000.0));
        // Minutes west of UTC.
        (date.get_timezone_offset() * -60.0) as i32
    });
}

/// The `rars` version this module was built from, so a page can report which
/// encoder wrote an archive.
#[wasm_bindgen(js_name = version)]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Tries `candidates` in order against one volume, stopping at the first proved correct.
/// Returns `{ correct, undetermined, needsPassword, opens }`, with candidates given by their
/// index in `candidates`; `opens` is false when none fits encrypted headers, or for a volume
/// cut short, which `allow_truncated` accepts.
#[wasm_bindgen(js_name = checkPassword)]
pub fn check_password(
    data: Vec<u8>,
    candidates: js_sys::Array,
    settings: JsValue,
    allow_truncated: bool,
) -> Result<JsValue, JsValue> {
    use rars_rs::password_check::{PasswordProbe, PasswordVerdict};
    let options = read_options(None, &settings)?;
    let options = options.as_read();
    let probe = PasswordProbe::read_owned(data, options, allow_truncated).map_err(js_error)?;
    let result = js_sys::Object::new();
    let undetermined = js_sys::Array::new();
    let mut winner = None;
    if probe.needs_password() {
        for (index, candidate) in candidates.iter().enumerate() {
            let password = password_bytes(Some(candidate.unchecked_into()))?.unwrap_or_default();
            match probe.check(&password, options).map_err(js_error)? {
                PasswordVerdict::Correct => {
                    set_error_field(&result, "correct", &(index as f64).into());
                    winner = Some(password);
                    break;
                }
                PasswordVerdict::Undetermined => {
                    undetermined.push(&(index as f64).into());
                }
                PasswordVerdict::Wrong => {}
            }
        }
    }
    set_error_field(&result, "undetermined", &undetermined);
    set_error_field(&result, "needsPassword", &probe.needs_password().into());
    let opens = match winner {
        Some(password) if probe.headers_encrypted() => {
            probe.open(&password, options).map_err(js_error)?.is_some()
        }
        _ => probe.into_archive().is_some(),
    };
    set_error_field(&result, "opens", &opens.into());
    Ok(result.into())
}

/// The file names of a `total`-volume set written as `version`, derived from the first
/// volume's name as RAR derives them.
#[wasm_bindgen(js_name = volumeNames)]
pub fn volume_names(first_name: &str, total: usize, version: &str) -> Result<Vec<String>, JsValue> {
    use rars_rs::volume_name::{for_writing, VolumeNaming};
    let naming = VolumeNaming::of(parse_format(version)?);
    let first = std::path::Path::new(first_name);
    (0..total)
        .map(|index| {
            for_writing(first, naming, index, total)
                .map(|name| name.to_string_lossy().into_owned())
                .ok_or_else(|| {
                    binding_error(
                        "INVALID_OPTION",
                        match naming {
                            VolumeNaming::Part => "volume output needs a file name",
                            VolumeNaming::Old => "old-style volume names run out after .z99",
                        },
                    )
                })
        })
        .collect()
}

/// The volumes of an older, longer set left past a new one of `total` written over it, to
/// remove once that is written. A file that would be read as part of the new set but can't be
/// tied to the old one is an error, thrown before anything is written.
///
/// `files` are the names in the folder. `identify(name)` returns a string that is the same for
/// every name of one file, or undefined when nothing has the name, and `read(name)` a file's bytes.
#[wasm_bindgen(js_name = leftoverVolumes)]
pub fn leftover_volumes(
    first_name: &str,
    total: usize,
    version: &str,
    password: Option<Password>,
    files: Vec<String>,
    identify: js_sys::Function,
    read: js_sys::Function,
) -> Result<Vec<String>, JsValue> {
    use rars_rs::volume_name::{for_writing, VolumeNaming};
    let naming = VolumeNaming::of(parse_format(version)?);
    let first = std::path::Path::new(first_name);
    let password = password_bytes(password)?;
    JsFolder::new(files, identify, read).leftovers(
        |index| for_writing(first, naming, index, total),
        total,
        password.as_deref(),
        &Default::default(),
    )
}

/// Whether `prefix` starts with a RAR signature.
#[wasm_bindgen(js_name = isRarFile)]
pub fn is_rar_file(prefix: &[u8]) -> bool {
    rars_rs::detect_archive_family(prefix).is_some()
}

/// Whether a RAR archive starts in `prefix`, at its start or behind a self-extractor stub,
/// found the way opening finds it.
#[wasm_bindgen(js_name = isRarFileSfx)]
pub fn is_rar_file_sfx(prefix: &[u8]) -> bool {
    rars_rs::find_archive_start(prefix, rars_rs::SFX_SCAN_LIMIT).is_some()
}

/// How many leading bytes `isRarFileSfx` needs.
#[wasm_bindgen(js_name = sfxProbeBytes)]
pub fn sfx_probe_bytes() -> f64 {
    (rars_rs::SFX_SCAN_LIMIT + rars_rs::detect::RAR50_SIGNATURE.len()) as f64
}

#[wasm_bindgen(js_name = formats)]
pub fn formats() -> Vec<String> {
    ArchiveVersion::ALL
        .iter()
        .map(|version| version.as_str().to_string())
        .collect()
}

fn set_error_field(object: &JsValue, name: &str, value: &JsValue) {
    js_sys::Reflect::set(object, &JsValue::from_str(name), value)
        .expect("new error records are extensible");
}

fn binding_error(code: &str, message: &str) -> JsValue {
    let error: JsValue = js_sys::Error::new(message).into();
    set_error_field(&error, "code", &JsValue::from_str(code));
    error
}

// Keep the wire names and exact byte counts testable without a JavaScript host.
fn limit_error_details(detail: &rars_rs::LimitDetail) -> Vec<(&'static str, String)> {
    let (limit, required) = if detail.kind == rars_rs::LimitKind::HeaderCount {
        ("limitHeaders", "requiredHeaders")
    } else {
        ("limitBytes", "requiredBytes")
    };
    let mut fields = vec![
        ("limitKind", detail.kind.code().to_owned()),
        (limit, detail.limit.to_string()),
        (required, detail.required.to_string()),
    ];
    if let Some(used) = detail.used {
        fields.push(("usedBytes", used.to_string()));
    }
    if let Some(dictionary) = detail.dictionary_size {
        fields.push(("dictionaryBytes", dictionary.to_string()));
    }
    fields
}

#[cfg(test)]
mod error_detail_tests {
    fn details(error: rars_rs::Error) -> Vec<(&'static str, String)> {
        super::limit_error_details(&error.limit_detail().unwrap())
    }

    #[test]
    fn header_count_details_keep_header_units_and_exact_integer_counts() {
        assert_eq!(
            details(rars_rs::Error::LimitExceeded(rars_rs::LimitDetail::new(
                rars_rs::LimitKind::HeaderCount,
                9_007_199_254_740_993,
                u64::MAX
            ))),
            [
                ("limitKind", "header_count".to_owned()),
                ("limitHeaders", "9007199254740993".to_owned()),
                ("requiredHeaders", "18446744073709551615".to_owned()),
            ]
        );
    }

    #[test]
    fn total_output_details_preserve_counts_above_javascript_integer_precision() {
        assert_eq!(
            details(rars_rs::Error::LimitExceeded(
                rars_rs::LimitDetail::new(rars_rs::LimitKind::TotalOutput, u64::MAX - 1, u64::MAX)
                    .with_used(9_007_199_254_740_993)
            )),
            [
                ("limitKind", "total_output".to_owned()),
                ("limitBytes", "18446744073709551614".to_owned()),
                ("requiredBytes", "18446744073709551615".to_owned()),
                ("usedBytes", "9007199254740993".to_owned()),
            ]
        );
    }

    #[test]
    fn limits_the_variant_list_missed_carry_their_numbers() {
        assert_eq!(
            details(rars_rs::Error::LimitExceeded(rars_rs::LimitDetail::new(
                rars_rs::LimitKind::SolidSkipBudget,
                1,
                2
            ))),
            [
                ("limitKind", "solid_skip_budget".to_owned()),
                ("limitBytes", "1".to_owned()),
                ("requiredBytes", "2".to_owned()),
            ]
        );
        assert_eq!(
            details(rars_rs::Error::LimitExceeded(
                rars_rs::LimitDetail::new(rars_rs::LimitKind::Memory, 1, 2).with_dictionary_size(3)
            )),
            [
                ("limitKind", "memory".to_owned()),
                ("limitBytes", "1".to_owned()),
                ("requiredBytes", "2".to_owned()),
                ("dictionaryBytes", "3".to_owned()),
            ]
        );
    }
}

fn js_error(error: rars_rs::Error) -> JsValue {
    // Volume faults the caller fixes are not damage, so they get their own codes, as in Python.
    let code = match error.root_cause() {
        rars_rs::Error::MissingVolume | rars_rs::Error::SolidVolumesNotRead => "MISSING_VOLUME",
        rars_rs::Error::VolumeOutOfOrder => "VOLUME_ORDER",
        // Only salvage reports these, after the member's bytes were delivered.
        rars_rs::Error::MemberCutShort { .. } => "MEMBER_CUT_SHORT",
        rars_rs::Error::MemberRanPastDeclaredSize { .. } => "MEMBER_RAN_PAST_DECLARED_SIZE",
        _ => error.kind().code(),
    };
    let record = binding_error(code, &error.to_string());
    let details = js_sys::Object::new();
    let contexts = js_sys::Array::new();
    for wrapper in error.contexts() {
        let context = js_sys::Object::new();
        match wrapper {
            rars_rs::Error::AtEntry {
                name, operation, ..
            } => {
                set_error_field(&context, "kind", &"entry".into());
                // Ordinary arrays survive worker messaging without transferring
                // or detaching any WASM-owned memory. Keep the raw name bytes.
                let bytes = js_sys::Array::new();
                for &byte in name {
                    bytes.push(&JsValue::from(byte));
                }
                set_error_field(&context, "nameBytes", &bytes);
                set_error_field(&context, "operation", &(*operation).into());
            }
            rars_rs::Error::AtArchiveOffset { offset, .. } => {
                set_error_field(&context, "kind", &"archiveOffset".into());
                set_error_field(&context, "offset", &offset.to_string().into());
            }
            rars_rs::Error::InVolume { index, .. } => {
                set_error_field(&context, "kind", &"volume".into());
                set_error_field(&context, "index", &(*index as f64).into());
            }
            _ => unreachable!("contexts yields only context wrappers"),
        }
        contexts.push(&context);
    }
    if contexts.length() != 0 {
        set_error_field(&details, "contexts", &contexts);
    }
    if let Some(limit) = error.limit_detail() {
        for (name, value) in limit_error_details(&limit) {
            set_error_field(&details, name, &value.into());
        }
    }
    // Python's errors carry it as `volume_index`. What is missing from the first volume is in
    // one before it, which has no number here.
    let missing = *error.root_cause() == rars_rs::Error::MissingVolume;
    if let Some(index) = error.volume_index().filter(|&index| !missing || index > 0) {
        set_error_field(&details, "volumeIndex", &(index as f64).into());
    }
    match error.root_cause() {
        rars_rs::Error::MemberCutShort { packed, present } => {
            set_error_field(&details, "packedBytes", &packed.to_string().into());
            set_error_field(&details, "presentBytes", &present.to_string().into());
        }
        rars_rs::Error::MemberRanPastDeclaredSize { declared } => {
            set_error_field(&details, "declaredBytes", &declared.to_string().into());
        }
        rars_rs::Error::Io(error) => {
            set_error_field(&details, "ioKind", &format!("{:?}", error.kind).into())
        }
        rars_rs::Error::Rar5Recovery(rars_rs::recovery::rar5::Error::Io(kind)) => {
            set_error_field(&details, "ioKind", &format!("{kind:?}").into())
        }
        _ => {}
    }
    set_error_field(&record, "details", &details);
    record
}

fn parse_format(name: &str) -> Result<ArchiveVersion, JsValue> {
    ArchiveVersion::from_name(name).ok_or_else(|| {
        binding_error(
            "UNSUPPORTED_FORMAT",
            &format!("unsupported RAR format: {name}"),
        )
    })
}

/// What is known about one member without decoding it.
#[wasm_bindgen]
#[derive(Clone)]
pub struct RarInfo {
    display_name: String,
    name: Vec<u8>,
    size: f64,
    packed_size: f64,
    crc: Option<u32>,
    host_os: Option<f64>,
    file_attr: f64,
    mtime: Option<f64>,
    atime: Option<f64>,
    birthtime: Option<f64>,
    encrypted: bool,
    stored: bool,
    solid: bool,
    directory: bool,
    split_before: bool,
    split_after: bool,
    volume_index: usize,
    link: bool,
}

#[wasm_bindgen]
impl RarInfo {
    /// The member name, decoded leniently. RAR names are bytes, and an archive
    /// written on a DOS codepage has no encoding recorded; use `nameBytes`
    /// when the exact bytes matter.
    #[wasm_bindgen(getter)]
    pub fn name(&self) -> String {
        self.display_name.clone()
    }

    /// The member name exactly as the header spells it.
    #[wasm_bindgen(getter, js_name = nameBytes)]
    pub fn name_bytes(&self) -> Vec<u8> {
        self.name.clone()
    }

    /// Decoded size in bytes.
    #[wasm_bindgen(getter)]
    pub fn size(&self) -> f64 {
        self.size
    }

    /// Stored size in bytes, before decoding.
    #[wasm_bindgen(getter, js_name = packedSize)]
    pub fn packed_size(&self) -> f64 {
        self.packed_size
    }

    /// CRC-32 of the decoded bytes, where the header carries one.
    #[wasm_bindgen(getter)]
    pub fn crc(&self) -> Option<u32> {
        self.crc
    }

    /// The host OS code from the header, where the format has the field.
    #[wasm_bindgen(getter, js_name = hostOs)]
    pub fn host_os(&self) -> Option<f64> {
        self.host_os
    }

    /// File attributes, whose meaning follows `hostOs`.
    #[wasm_bindgen(getter, js_name = fileAttr)]
    pub fn file_attr(&self) -> f64 {
        self.file_attr
    }

    /// Modification time in Unix seconds, with any fraction the archive keeps.
    #[wasm_bindgen(getter)]
    pub fn mtime(&self) -> Option<f64> {
        self.mtime
    }

    /// Access time in Unix seconds, where the archive records one.
    #[wasm_bindgen(getter)]
    pub fn atime(&self) -> Option<f64> {
        self.atime
    }

    /// Creation time in Unix seconds, where the archive records one.
    #[wasm_bindgen(getter)]
    pub fn birthtime(&self) -> Option<f64> {
        self.birthtime
    }

    /// Whether the member's data is encrypted.
    #[wasm_bindgen(getter, js_name = isEncrypted)]
    pub fn is_encrypted(&self) -> bool {
        self.encrypted
    }

    /// Whether the member is stored rather than compressed.
    #[wasm_bindgen(getter, js_name = isStored)]
    pub fn is_stored(&self) -> bool {
        self.stored
    }

    /// Whether the member is part of a solid stream, so decoding it means
    /// decoding everything before it.
    #[wasm_bindgen(getter, js_name = isSolid)]
    pub fn is_solid(&self) -> bool {
        self.solid
    }

    /// Whether the entry is a directory rather than a file.
    #[wasm_bindgen(getter, js_name = isDirectory)]
    pub fn is_directory(&self) -> bool {
        self.directory
    }

    /// Whether the member continues from the previous volume.
    #[wasm_bindgen(getter, js_name = isSplitBefore)]
    pub fn is_split_before(&self) -> bool {
        self.split_before
    }

    /// Whether the member continues past the volumes there are.
    #[wasm_bindgen(getter, js_name = isSplitAfter)]
    pub fn is_split_after(&self) -> bool {
        self.split_after
    }

    /// The volume the member starts in, counting the first as 0.
    #[wasm_bindgen(getter, js_name = volumeIndex)]
    pub fn volume_index(&self) -> usize {
        self.volume_index
    }

    /// Whether the member is a link, whose target `readLink` reads.
    #[wasm_bindgen(getter, js_name = isLink)]
    pub fn is_link(&self) -> bool {
        self.link
    }
}

/// An archive opened for reading.
#[wasm_bindgen]
pub struct RarFile {
    archive: Archive<'static>,
    infos: Vec<RarInfo>,
    /// What the names in `infos` were decoded with.
    encoding: Option<LegacyNameEncoding>,
    opening: Opening,
}

#[derive(Clone, Default)]
struct Opening {
    password: Option<Vec<u8>>,
    encoding: Option<LegacyNameEncoding>,
    start: VolumeStart,
    /// The first volume's.
    file_name: Option<PathBuf>,
}

/// One call's settings, on what it reads.
struct Reading {
    archive: Archive<'static>,
    encoding: Option<LegacyNameEncoding>,
    _later: Option<callbacks::LaterVolumes>,
}

impl Reading {
    /// Throws what a callback threw, if one did, in place of the error that caused.
    fn run<T>(
        &self,
        phase: &'static str,
        progress: Option<js_sys::Function>,
        errors: Option<member_errors::Reporting>,
        read: impl FnOnce(&Archive<'_>) -> rars_rs::Result<T>,
    ) -> Result<T, JsValue> {
        let reporter = progress::ReadReporter::new(phase);
        let archive = self.archive.with(|mut options| {
            if progress.is_some() {
                options = options.progress(&reporter).cancellation(&reporter.stop);
            }
            if errors.is_some() {
                options = options.on_member_error(&member_errors::handle);
            }
            options
        });
        let result = progress::watching(progress, || read(&archive));
        callbacks::outcome(result.map_err(delivery::cause))
    }
}

#[wasm_bindgen]
impl RarFile {
    /// Parse `data` as an archive. The headers are read now and the member
    /// data is decoded on demand, so opening a large archive is cheap.
    ///
    /// A password is needed here only when the archive's headers are
    /// encrypted; for encrypted data in plain headers, pass it to `read`
    /// instead. `fileName` tells where an old volume is in its set, when its
    /// headers don't.
    #[wasm_bindgen(constructor)]
    pub fn new(
        data: Vec<u8>,
        password: Option<Password>,
        settings: JsValue,
        file_name: Option<String>,
    ) -> Result<RarFile, JsValue> {
        Self::open(data, password, &settings, file_name)
    }

    /// Parse an ordered set of archive volumes. `fileName` is the first one's.
    #[wasm_bindgen(js_name = openVolumes)]
    pub fn open_volumes(
        volumes: js_sys::Array,
        password: Option<Password>,
        settings: JsValue,
        file_name: Option<String>,
    ) -> Result<RarFile, JsValue> {
        let volumes = volumes
            .iter()
            .map(|volume| match volume.dyn_into::<js_sys::Uint8Array>() {
                Ok(volume) => Ok(volume.to_vec()),
                Err(_) => Err(binding_error(
                    "INVALID_OPTION",
                    "each volume must be a Uint8Array",
                )),
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::open(volumes, password, &settings, file_name)
    }

    /// The set this volume starts. `find(index)` is asked for each volume after it that is
    /// needed, until one is marked as the last or it returns undefined.
    #[wasm_bindgen(js_name = withVolumes)]
    pub fn with_volumes(&self, find: js_sys::Function) -> Result<RarFile, JsValue> {
        let _later = callbacks::LaterVolumes::from(find);
        let set = self.archive.with_volumes(callbacks::later_volume);
        callbacks::outcome(Self::list(set, self.opening.clone()))
    }

    /// The volume that the members listed stop short of, counting the first as 0.
    #[wasm_bindgen(getter, js_name = missingVolume)]
    pub fn missing_volume(&self) -> Result<Option<usize>, JsValue> {
        self.archive.missing_volume().map_err(js_error)
    }

    /// The resolved source encoding for legacy filenames.
    #[wasm_bindgen(getter, js_name = legacyNameEncoding)]
    pub fn legacy_name_encoding(&self) -> Option<String> {
        self.encoding.map(|encoding| encoding.as_str().to_owned())
    }

    /// Where the file ends early, or undefined: `{ block, name, offset, started,
    /// membersComplete, volumeIndex, message }`, from the first volume that does.
    /// `block` is `member`, `recoveryRecord`, `service`, `comment`, `end` or `unknown`,
    /// and `name` the stored name of a cut member or service block.
    pub fn truncation(&self) -> Result<JsValue, JsValue> {
        use rars_rs::TruncatedBlock as Block;
        let Some((volume_index, truncation)) = self.archive.truncation().map_err(js_error)? else {
            return Ok(JsValue::UNDEFINED);
        };
        let (block, name) = match &truncation.block {
            Block::Member(name) => ("member", Some(name)),
            Block::RecoveryRecord => ("recoveryRecord", None),
            Block::Service(name) => ("service", Some(name)),
            Block::Comment => ("comment", None),
            Block::End => ("end", None),
            _ => ("unknown", None),
        };
        let record = js_sys::Object::new();
        set_error_field(&record, "block", &block.into());
        if let Some(name) = name {
            set_error_field(&record, "name", &js_sys::Uint8Array::from(name.as_slice()));
        }
        set_error_field(&record, "offset", &(truncation.offset as f64).into());
        set_error_field(&record, "started", &truncation.started.into());
        set_error_field(
            &record,
            "membersComplete",
            &truncation.members_complete.into(),
        );
        set_error_field(&record, "volumeIndex", &(volume_index as f64).into());
        set_error_field(&record, "message", &truncation.to_string().into());
        Ok(record.into())
    }

    /// The damaged headers salvage read past, in file order: `{ kind, offset,
    /// volumeIndex, message }`, `kind` one of `checksum`, `droppedRecord`,
    /// `unreadable`, `resynced` or `quickOpenCopy`.
    #[wasm_bindgen(js_name = headerDamage)]
    pub fn header_damage(&self) -> Result<js_sys::Array, JsValue> {
        use rars_rs::HeaderDamageKind as Kind;
        let list = js_sys::Array::new();
        for (volume_index, damage) in self.archive.header_damage().map_err(js_error)? {
            let kind = match damage.kind {
                Kind::Checksum { .. } => "checksum",
                Kind::DroppedRecord { .. } => "droppedRecord",
                Kind::Resynced { .. } => "resynced",
                Kind::QuickOpenCopy { .. } => "quickOpenCopy",
                _ => "unreadable",
            };
            let record = js_sys::Object::new();
            set_error_field(&record, "kind", &kind.into());
            set_error_field(&record, "offset", &(damage.offset as f64).into());
            set_error_field(&record, "volumeIndex", &(volume_index as f64).into());
            set_error_field(&record, "message", &damage.to_string().into());
            list.push(&record);
        }
        Ok(list)
    }

    /// The split members salvage left out of a volume set, in archive order:
    /// `{ name, nameBytes, volumeIndex, missing }`, `missing` one of `start`, `end`
    /// or `both`.
    #[wasm_bindgen(js_name = incompleteMembers)]
    pub fn incomplete_members(&self) -> Result<js_sys::Array, JsValue> {
        use rars_rs::MissingPart;
        let list = js_sys::Array::new();
        for member in self.archive.incomplete_members().map_err(js_error)? {
            let name = member.decoded_name(self.encoding).map_err(js_error)?;
            let missing = match member.missing {
                MissingPart::Start => "start",
                MissingPart::End => "end",
                _ => "both",
            };
            let record = js_sys::Object::new();
            set_error_field(
                &record,
                "name",
                &String::from_utf8_lossy(&name).as_ref().into(),
            );
            let name_bytes = js_sys::Uint8Array::from(member.name.as_slice());
            set_error_field(&record, "nameBytes", &name_bytes);
            set_error_field(&record, "volumeIndex", &(member.volume as f64).into());
            set_error_field(&record, "missing", &missing.into());
            list.push(&record);
        }
        Ok(list)
    }

    /// Every member name, in archive order.
    #[wasm_bindgen(js_name = names)]
    pub fn names(&self) -> Vec<String> {
        self.infos.iter().map(RarInfo::name).collect()
    }

    /// Every member's metadata, in archive order.
    #[wasm_bindgen(js_name = entries)]
    pub fn entries(&self) -> Vec<RarInfo> {
        self.infos.clone()
    }

    /// One member's metadata, or `undefined` when no member has that name.
    #[wasm_bindgen(js_name = getInfo)]
    pub fn get_info(&self, name: &str) -> Option<RarInfo> {
        self.index_of(name).map(|index| self.infos[index].clone())
    }

    /// Decode one member.
    ///
    /// Each call starts a new decoder session. Use `readMany` for several
    /// members so required solid predecessors are decoded once.
    pub fn read(
        &self,
        name: &str,
        password: Option<Password>,
        settings: JsValue,
    ) -> Result<Vec<u8>, JsValue> {
        let index = self.index_of(name).ok_or_else(|| {
            js_error(rars_rs::Error::EntryNotFound.at_entry(name.as_bytes().to_vec(), "reading"))
        })?;
        self.read_at(index, password, settings, None, None)
    }

    /// Decode one member by archive-order index.
    ///
    /// Given `memberError`, a member that fails is reported to it instead of failing
    /// the call, and the call returns what was delivered for it: everything decoded
    /// before the failure under salvage, and nothing otherwise.
    #[wasm_bindgen(js_name = readAt)]
    pub fn read_at(
        &self,
        index: usize,
        password: Option<Password>,
        settings: JsValue,
        progress: Option<js_sys::Function>,
        member_error: Option<js_sys::Function>,
    ) -> Result<Vec<u8>, JsValue> {
        let mut read = self.read_members(&[index], password, &settings, progress, member_error)?;
        Ok(read.pop().expect("one buffer for each member"))
    }

    /// Decode selected indices in one session, preserving order and duplicates.
    /// `memberError` works as in `readAt`, for each member that fails.
    #[wasm_bindgen(js_name = readMany)]
    pub fn read_many(
        &self,
        indices: Vec<u32>,
        password: Option<Password>,
        settings: JsValue,
        progress: Option<js_sys::Function>,
        member_error: Option<js_sys::Function>,
    ) -> Result<js_sys::Array, JsValue> {
        let indices: Vec<_> = indices.into_iter().map(|index| index as usize).collect();
        let read = self.read_members(&indices, password, &settings, progress, member_error)?;
        let read = read.iter().map(|data| js_sys::Uint8Array::from(&**data));
        Ok(read.collect())
    }

    /// Decode every member and discard the bytes, throwing on the first
    /// checksum failure or wrong password. Given `laterVolume`, the set's later
    /// volumes are each asked of it by index as they are needed, until it returns undefined.
    /// Given `memberError`, each member that fails is reported to it instead,
    /// and the call carries on.
    pub fn test(
        &self,
        password: Option<Password>,
        settings: JsValue,
        progress: Option<js_sys::Function>,
        later_volume: Option<js_sys::Function>,
        member_error: Option<js_sys::Function>,
    ) -> Result<(), JsValue> {
        let reading = self.reading(password_bytes(password)?, &settings, later_volume)?;
        let errors = member_errors::Reporting::start(member_error, reading.encoding, false);
        reading.run("testing", progress, errors, |archive| archive.test())
    }

    /// The archive comment, or `undefined` when there is none.
    #[wasm_bindgen(getter)]
    pub fn comment(&self) -> Result<Option<Vec<u8>>, JsValue> {
        self.read_comment(None, JsValue::UNDEFINED)
    }

    /// Decode the archive comment under the supplied read policies.
    #[wasm_bindgen(js_name = readComment)]
    pub fn read_comment(
        &self,
        password: Option<Password>,
        settings: JsValue,
    ) -> Result<Option<Vec<u8>>, JsValue> {
        let reading = self.reading(password_bytes(password)?, &settings, None)?;
        reading.archive.comment().map_err(js_error)
    }

    /// The comment attached to the member at `index`, or `undefined` when it has none.
    #[wasm_bindgen(js_name = readMemberComment)]
    pub fn read_member_comment(
        &self,
        index: usize,
        password: Option<Password>,
        settings: JsValue,
    ) -> Result<Option<Vec<u8>>, JsValue> {
        let member = self.member(index)?;
        let reading = self.reading(password_bytes(password)?, &settings, None)?;
        reading.archive.member_comment(member).map_err(js_error)
    }

    /// The raw target of the link at `index`; it is read from the headers and never followed.
    #[wasm_bindgen(js_name = readLink)]
    pub fn read_link(
        &self,
        index: usize,
        password: Option<Password>,
        settings: JsValue,
    ) -> Result<Vec<u8>, JsValue> {
        let member = self.member(index)?;
        let reading = self.reading(password_bytes(password)?, &settings, None)?;
        let target = reading.archive.read_link(member).map_err(js_error)?;
        target.ok_or_else(|| {
            if member.meta.is_redirection {
                binding_error(
                    "UNSUPPORTED_FEATURE",
                    "member is a kind of link rars cannot read",
                )
            } else {
                let name = member.meta.name_lossy();
                binding_error("INVALID_OPTION", &format!("{name} is not a link"))
            }
        })
    }

    /// Whether any member is encrypted.
    #[wasm_bindgen(getter, js_name = needsPassword)]
    pub fn needs_password(&self) -> bool {
        self.infos.iter().any(|info| info.encrypted)
    }

    /// Decodes the entries at `indices` (every entry when undefined) in one pass and hands
    /// each to `deliver(entry, bytes)` once the core has verified it. `entry` is
    /// `{ path, stored, isDirectory, mtime, mode, modeEarly }` for a file or directory, where
    /// `path` is the safe relative output path, `/`-separated, and `stored` the same before
    /// flattening. `mode` is the permission bits to give it, if any, and `modeEarly` whether
    /// a file can take them before it is published; otherwise they wait for the end, so
    /// later members can still read it.
    /// A link comes as `{ path, stored, link: { kind, target, directory } }` with no bytes,
    /// `kind` one of `symlink`, `junction`, `hardlink` or `copy`, or with `skipped: true`
    /// and its raw target when following it could leave the output directory.
    /// `symlinks` is `inside`, `all` or `skip`, as unrar's `-ol`, `-ola` and `-ol-`:
    /// `all` delivers a symlink or junction leading outside with its stored target
    /// instead of skipping it; `skip` leaves them out undelivered, and a hard link or
    /// copy to one fails as its own member.
    /// `readLink(path)` answers for that check: the target of the symbolic link already at
    /// `path` under the output directory, or undefined.
    ///
    /// What `deliver` throws ends the call, unless its `code` says that something is wrong with
    /// the member or its name, which fails that member alone.
    ///
    /// Given `memberError`, each member that fails is reported to it and the call carries
    /// on; a reported member is not delivered, unless `keepBroken`, when it is delivered
    /// with what it was given and `broken: true`. One that failed on its password is not.
    #[wasm_bindgen(js_name = extractEach)]
    #[allow(clippy::too_many_arguments)] // JavaScript arguments.
    pub fn extract_each(
        &self,
        indices: Option<Vec<u32>>,
        password: Option<Password>,
        settings: JsValue,
        flatten: bool,
        posix: bool,
        symlinks: String,
        deliver: js_sys::Function,
        read_link: js_sys::Function,
        later_volume: Option<js_sys::Function>,
        progress: Option<js_sys::Function>,
        member_error: Option<js_sys::Function>,
        keep_broken: bool,
    ) -> Result<(), JsValue> {
        use rars_rs::{filename::NameRules, SymlinkPolicy};
        let symlinks = match symlinks.as_str() {
            "inside" => SymlinkPolicy::Inside,
            "all" => SymlinkPolicy::All,
            "skip" => SymlinkPolicy::Skip,
            _ => {
                return Err(js_sys::TypeError::new(
                    "symlinks must be \"inside\", \"all\" or \"skip\"",
                )
                .into())
            }
        };
        let reading = self.reading(password_bytes(password)?, &settings, later_volume)?;
        let errors = member_errors::Reporting::start(member_error, reading.encoding, keep_broken);
        let sink = delivery::Delivery {
            deliver,
            tree: delivery::JsTree(read_link),
            family: self.archive.family(),
            encoding: reading.encoding,
            // The host Node runs on, which this build can't tell.
            rules: if posix {
                NameRules::ANY
            } else {
                NameRules::WINDOWS
            },
            flatten,
            symlinks,
            skipped_symlinks: Default::default(),
        };
        let indices: Option<Vec<_>> =
            indices.map(|indices| indices.into_iter().map(|index| index as usize).collect());
        let done = reading.run("extracting", progress, errors, |archive| match &indices {
            Some(indices) => archive.extract_members_to(indices, sink),
            None => archive.extract_to(sink),
        });
        delivery::clear();
        done.map(drop)
    }

    /// The name of the first volume of the set in which this, called `name`, is a later one, from
    /// the names in its folder; undefined when it is not there, or a volume between them isn't.
    /// One that isn't named `.rar` may be some other program.
    #[wasm_bindgen(js_name = firstVolumeName)]
    pub fn first_volume_name(&self, name: &str, files: Vec<String>) -> Option<String> {
        let files: Vec<_> = files.into_iter().map(Into::into).collect();
        self.first()
            .first_volume_among(std::path::Path::new(name), &files)
            .map(|first| first.to_string_lossy().into_owned())
    }

    /// The file name of volume `index` of the set, counted from this one, as RAR names it;
    /// undefined when `fileName` can't take a number, or wasn't given.
    #[wasm_bindgen(js_name = volumeName)]
    pub fn volume_name(&self, index: usize) -> Option<String> {
        let name = self.opening.file_name.as_deref()?;
        let name = self.first().volume_path_from(name, index)?;
        Some(name.to_string_lossy().into_owned())
    }

    /// Whether the (first) archive opened is one volume of a set.
    #[wasm_bindgen(getter, js_name = isVolume)]
    pub fn is_volume(&self) -> bool {
        self.first().is_volume()
    }

    /// The (first) archive's place in its set, counting the first as 0; undefined when
    /// its headers don't record it.
    #[wasm_bindgen(getter, js_name = volumeIndex)]
    pub fn volume_index(&self) -> Option<f64> {
        self.first().volume_index().map(|index| index as f64)
    }

    /// Whether the (first) archive starts its set; undefined when its headers can't tell.
    #[wasm_bindgen(getter, js_name = isFirstVolume)]
    pub fn is_first_volume(&self) -> Option<bool> {
        self.first().is_first_volume()
    }

    /// Whether the (first) archive is a later volume of its set, by its headers or, where they
    /// don't say, its file name.
    #[wasm_bindgen(getter, js_name = startsLate)]
    pub fn starts_late(&self) -> bool {
        self.first().starts_late(self.opening.file_name.as_deref())
    }

    /// How the set names its volume files: "part" or "old".
    #[wasm_bindgen(getter, js_name = volumeNaming)]
    pub fn volume_naming(&self) -> String {
        match self.first().volume_naming() {
            rars_rs::volume_name::VolumeNaming::Part => "part",
            rars_rs::volume_name::VolumeNaming::Old => "old",
        }
        .to_string()
    }

    /// Where the RAR data starts, which is past the stub in a self-extracting
    /// archive and zero otherwise.
    #[wasm_bindgen(getter, js_name = sfxOffset)]
    pub fn sfx_offset(&self) -> f64 {
        self.first().sfx_offset() as f64
    }

    /// Which family of the format this archive belongs to: `rar13`,
    /// `rar15_40` or `rar50_plus`.
    #[wasm_bindgen(getter)]
    pub fn family(&self) -> String {
        self.archive.family().as_str().to_string()
    }
}

impl RarFile {
    fn open(
        source: impl Into<rars_rs::Source>,
        password: Option<Password>,
        settings: &JsValue,
        file_name: Option<String>,
    ) -> Result<Self, JsValue> {
        let opening = Opening {
            password: password_bytes(password)?,
            encoding: name_encoding(settings)?,
            start: volume_start(settings)?,
            file_name: file_name.map(PathBuf::from),
        };
        let options = read_options(opening.password.clone(), settings)?
            .start(opening.start)
            .file_name(opening.file_name.clone());
        Archive::open_with_options(source, options)
            .and_then(|archive| Self::list(archive, opening))
            .map_err(js_error)
    }

    fn list(archive: Archive<'static>, opening: Opening) -> rars_rs::Result<Self> {
        let encoding = match opening.encoding {
            Some(LegacyNameEncoding::Detect) => archive.detect_legacy_name_encoding(),
            encoding => encoding,
        };
        let infos = archive
            .members()?
            .iter()
            .map(|member| RarInfo::new(member, encoding))
            .collect::<rars_rs::Result<_>>()?;
        Ok(Self {
            archive,
            infos,
            encoding,
            opening,
        })
    }

    fn first(&self) -> &rars_rs::ParsedFile {
        self.archive.start_volume()
    }

    fn index_of(&self, name: &str) -> Option<usize> {
        let named = |info: &RarInfo| info.name == name.as_bytes();
        self.infos.iter().rposition(named)
    }

    fn member(&self, index: usize) -> Result<&ArchiveMember, JsValue> {
        let members = self.archive.members().map_err(js_error)?;
        members.get(index).ok_or_else(|| {
            binding_error(
                "ENTRY_NOT_FOUND",
                &format!("no such archive entry index: {index}"),
            )
        })
    }

    /// `later_volume(index)` gives the volumes after the first, in place of those it was opened with.
    fn reading(
        &self,
        password: Option<Vec<u8>>,
        settings: &JsValue,
        later_volume: Option<js_sys::Function>,
    ) -> Result<Reading, JsValue> {
        let password = password.or_else(|| self.opening.password.clone());
        let options = read_options(password, settings)?;
        let requested = name_encoding(settings)?;
        let detects = requested == Some(LegacyNameEncoding::Detect);
        let arrives = later_volume.is_some();
        let _later = later_volume.map(callbacks::LaterVolumes::from);
        let archive = if !arrives {
            self.archive.clone()
        } else if detects {
            // Every name is wanted before the first is used.
            self.archive.with_volumes(callbacks::later_volume)
        } else {
            let volumes = (1..).map_while(callbacks::later_volume);
            self.archive.arriving(volumes)
        };
        let archive = archive.with(|_| options);
        let encoding = if detects {
            archive.detect_legacy_name_encoding()
        } else {
            requested.or(self.encoding)
        };
        // Detecting asks for volumes, and says nothing of one that couldn't be given.
        if let Some(thrown) = callbacks::take_raised() {
            return Err(thrown);
        }
        Ok(Reading {
            archive: archive.with(|options| options.legacy_name_encoding(encoding)),
            encoding,
            _later,
        })
    }

    fn read_members(
        &self,
        indices: &[usize],
        password: Option<Password>,
        settings: &JsValue,
        progress: Option<js_sys::Function>,
        member_error: Option<js_sys::Function>,
    ) -> Result<Vec<Vec<u8>>, JsValue> {
        let reading = self.reading(password_bytes(password)?, settings, None)?;
        let members = indices.iter().map(|&index| self.member(index));
        let members = members.collect::<Result<Vec<_>, _>>()?;
        let errors = member_errors::Reporting::start(member_error, reading.encoding, false);
        reading.run("reading", progress, errors, |archive| {
            archive.read_many(members)
        })
    }
}

/// The folder a volume set is written in, as the Node worker reaches it: by file name.
struct JsFolder {
    files: Vec<String>,
    identify: js_sys::Function,
    read: js_sys::Function,
    /// What `identify` threw, raised in place of the error it caused.
    raised: std::cell::RefCell<Option<JsValue>>,
}

impl JsFolder {
    fn new(files: Vec<String>, identify: js_sys::Function, read: js_sys::Function) -> Self {
        Self {
            files,
            identify,
            read,
            raised: std::cell::RefCell::new(None),
        }
    }

    fn leftovers(
        &self,
        name: impl Fn(usize) -> Option<std::path::PathBuf>,
        total: usize,
        password: Option<&[u8]>,
        given: &std::collections::HashSet<String>,
    ) -> Result<Vec<String>, JsValue> {
        rars_rs::old_volumes::leftover_volumes_in(self, name, total, password, given)
            .map(|paths| {
                paths
                    .iter()
                    .map(|path| path.to_string_lossy().into_owned())
                    .collect()
            })
            .map_err(|error| self.raised.take().unwrap_or_else(|| js_error(error)))
    }

    fn call(function: &js_sys::Function, path: &std::path::Path) -> Result<JsValue, JsValue> {
        function.call1(&JsValue::NULL, &path.to_string_lossy().as_ref().into())
    }
}

impl rars_rs::old_volumes::SetFolder for JsFolder {
    type Identity = String;

    fn exists(&self, path: &std::path::Path) -> std::io::Result<bool> {
        Self::call(&self.identify, path)
            .map(|identity| !identity.is_undefined())
            .map_err(|error| {
                *self.raised.borrow_mut() = Some(error);
                std::io::Error::other("identify raised an exception")
            })
    }

    fn identity(&self, path: &std::path::Path) -> Option<String> {
        Self::call(&self.identify, path).ok()?.as_string()
    }

    fn set_of(&self, volume: &std::path::Path) -> Vec<std::path::PathBuf> {
        let files = self.files.iter().map(Into::into);
        rars_rs::volume_name::find_set_among(volume, files, self.identity(volume).is_some())
    }

    fn read(
        &self,
        path: &std::path::Path,
        options: rars_rs::ArchiveReadOptions<'_>,
    ) -> Option<rars_rs::ParsedFile> {
        let bytes = Self::call(&self.read, path).ok()?;
        let bytes = bytes.dyn_into::<js_sys::Uint8Array>().ok()?.to_vec();
        rars_rs::ArchiveReader::read_owned_with_options(bytes, options).ok()
    }
}

impl RarInfo {
    fn new(member: &ArchiveMember, encoding: Option<LegacyNameEncoding>) -> rars_rs::Result<Self> {
        // A malformed extended time record still leaves the main header's time.
        let times = member.times().unwrap_or_else(|_| rars_rs::FileTimes {
            modified: member.meta.modification_time(),
            ..Default::default()
        });
        let seconds = |time: Option<rars_rs::Timestamp>| {
            time.map(|time| time.unix_seconds() as f64 + f64::from(time.nanoseconds()) / 1e9)
        };
        Ok(Self {
            display_name: String::from_utf8_lossy(&member.decoded_name(encoding)?).into_owned(),
            name: member.meta.name.clone(),
            size: member.meta.unpacked_size as f64,
            packed_size: member.meta.packed_size as f64,
            crc: member.crc32(),
            host_os: member.meta.host_os.map(|os| os as f64),
            file_attr: member.meta.file_attr as f64,
            mtime: seconds(times.modified),
            atime: seconds(times.accessed),
            birthtime: seconds(times.created),
            encrypted: member.meta.is_encrypted,
            stored: member.meta.is_stored,
            solid: member.is_solid(),
            directory: member.meta.is_directory,
            split_before: member.meta.is_split_before,
            split_after: member.meta.is_split_after,
            volume_index: member.volume_index(),
            link: member.meta.is_redirection || member.is_legacy_unix_symlink(),
        })
    }
}

/// Options for a new [`RarBuilder`], passed as a plain object.
#[wasm_bindgen(typescript_custom_section)]
const BUILDER_OPTIONS: &'static str = r#"
export interface RarBuilderOptions {
  /** Archive format to write. Defaults to "rar50". */
  format?: "rar13" | "rar14" | "rar15" | "rar20" | "rar29" | "rar30" | "rar40" | "rar50" | "rar70";
  /** Compression level from 0 to 5. Defaults to 3. */
  compression?: number;
  /** Store members without compressing them. Overrides `compression`. */
  store?: boolean;
  /** Compress members against each other rather than independently. */
  solid?: boolean;
  /** Encrypt member data. */
  password?: Uint8Array | string;
  /** Encrypt the headers too, hiding member names. Requires `password`. */
  encryptHeaders?: boolean;
  /** Store a BLAKE2sp hash of each member beside its CRC32. RAR 5 and later. */
  blake2sp?: boolean;
  /** Archive comment. */
  comment?: Uint8Array | string;
  /** Add a recovery record covering this percentage of the archive. */
  recoveryPercent?: number;
  /** Split into volumes of at most this many bytes; use `toVolumes()`. */
  volumeSize?: number;
  /**
   * Bytes a write may use: a ceiling for RAR 5 and 7, excluding inputs and
   * runtime overhead; older versions run fewer entries at once to keep to it.
   */
  memoryLimit?: number | bigint;
}

export interface RarEntryOptions {
  /** Modification time in Unix seconds; a fraction is kept where the format can. */
  mtime?: number;
  /** File mode, as `st_mode` from `stat`. */
  mode?: number;
}
"#;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(typescript_type = "RarBuilderOptions")]
    pub type RarBuilderOptions;

    #[wasm_bindgen(typescript_type = "RarEntryOptions")]
    pub type RarEntryOptions;

    #[wasm_bindgen(typescript_type = "Uint8Array | string")]
    pub type Password;
}

impl RarBuilder {
    /// Queues one member with its `mtime`, `mode`, `atime`, `birthtime` and `comment` options.
    fn add_entry(
        &mut self,
        name: Vec<u8>,
        data: Vec<u8>,
        options: &JsValue,
    ) -> Result<(), JsValue> {
        self.inner
            .add_bytes(
                name,
                data,
                opt_timestamp(options, "mtime")?,
                opt_number(options, "mode")?.map(|n| n as u32),
            )
            .map_err(js_error)?;
        self.finish_entry(options)
    }

    /// The options every kind of member takes once it is queued: its comment, and access and
    /// creation times, which only RAR 5 keeps.
    fn finish_entry(&mut self, options: &JsValue) -> Result<(), JsValue> {
        let id = self.inner.member_ids().last().expect("member just added");
        let comment = opt_bytes(options, "comment")?;
        if comment.is_some() {
            self.inner
                .set_file_comment_by_id(id, comment)
                .map_err(js_error)?;
        }
        let accessed = opt_timestamp(options, "atime")?;
        let created = opt_timestamp(options, "birthtime")?;
        if accessed.is_some() || created.is_some() {
            self.inner
                .set_times_by_id(
                    id,
                    rars_rs::FileTimes {
                        modified: None,
                        created,
                        accessed,
                    },
                )
                .map_err(js_error)?;
        }
        Ok(())
    }
}

/// Assembles an archive from members added one at a time.
#[wasm_bindgen]
pub struct RarBuilder {
    inner: Builder,
    resources: rars_rs::WriterResources,
    rewrite: Option<Rewrite>,
}

/// An archive being written again: where its members' payloads come from.
struct Rewrite {
    archives: Vec<rars_rs::ParsedFile>,
    password: Option<Vec<u8>>,
    settings: JsValue,
    /// Payloads still to stage, by builder member id.
    payloads: std::collections::HashMap<usize, rars_rs::RewritePayload>,
    max_staged_bytes: Option<u64>,
}

#[wasm_bindgen]
impl RarBuilder {
    /// A builder for the format named in `options`, defaulting to RAR 5 at
    /// compression level 3.
    #[wasm_bindgen(constructor)]
    pub fn new(options: Option<RarBuilderOptions>) -> Result<RarBuilder, JsValue> {
        let options: JsValue = match options {
            Some(options) => options.into(),
            None => JsValue::UNDEFINED,
        };
        let format = match opt_string(&options, "format")? {
            Some(name) => parse_format(&name)?,
            None => ArchiveVersion::Rar50,
        };
        let compression = opt_number(&options, "compression")?
            .map(|level| level as u8)
            .unwrap_or(3);
        let mut resources = rars_rs::WriterResources::default();
        if let Some(limit) = read_limit(&options, "memoryLimit")? {
            resources = resources.with_memory_limit(limit);
        }
        Ok(Self {
            resources,
            rewrite: None,
            inner: Builder::new(format)
                .compression_level(Some(compression))
                .store(opt_bool(&options, "store")?)
                .solid(opt_bool(&options, "solid")?)
                .password(opt_bytes(&options, "password")?)
                .header_encryption(opt_bool(&options, "encryptHeaders")?)
                .blake2sp(opt_bool(&options, "blake2sp")?)
                .comment(opt_bytes(&options, "comment")?)
                .recovery_percent(opt_number(&options, "recoveryPercent")?.map(|n| n as u64))
                .volume_size(opt_number(&options, "volumeSize")?.map(|n| n as usize)),
        })
    }

    /// Queue `data` under `name`.
    ///
    /// Names that would escape an extraction directory are refused here rather
    /// than written and refused later: absolute paths, `..`, drive letters.
    #[wasm_bindgen(js_name = addBytes)]
    pub fn add_bytes(
        &mut self,
        name: &str,
        data: Vec<u8>,
        options: Option<RarEntryOptions>,
    ) -> Result<(), JsValue> {
        let options: JsValue = match options {
            Some(options) => options.into(),
            None => JsValue::UNDEFINED,
        };
        self.add_entry(name.as_bytes().to_vec(), data, &options)
    }

    /// Queue `data` under an exact byte name. Internal worker-facing variant.
    #[wasm_bindgen(js_name = addBytesRaw)]
    pub fn add_bytes_raw(
        &mut self,
        name: Vec<u8>,
        data: Vec<u8>,
        options: Option<RarEntryOptions>,
    ) -> Result<(), JsValue> {
        let options: JsValue = match options {
            Some(options) => options.into(),
            None => JsValue::UNDEFINED,
        };
        self.add_entry(name, data, &options)
    }

    /// Queue an explicit, possibly empty directory.
    #[wasm_bindgen(js_name = addDirectory)]
    pub fn add_directory(
        &mut self,
        name: Vec<u8>,
        options: Option<RarEntryOptions>,
    ) -> Result<(), JsValue> {
        let options: JsValue = options.map_or(JsValue::UNDEFINED, Into::into);
        self.inner
            .add_directory(
                name,
                opt_timestamp(&options, "mtime")?,
                opt_number(&options, "mode")?.map(|n| n as u32),
            )
            .map_err(js_error)?;
        self.finish_entry(&options)
    }

    /// Queue a Unix symbolic link to `target`, which is stored as given and never followed.
    #[wasm_bindgen(js_name = addSymlink)]
    pub fn add_symlink(
        &mut self,
        name: Vec<u8>,
        target: Vec<u8>,
        options: Option<RarEntryOptions>,
    ) -> Result<(), JsValue> {
        let options: JsValue = options.map_or(JsValue::UNDEFINED, Into::into);
        self.inner
            .add_unix_symlink(
                name,
                target,
                opt_bool(&options, "targetIsDirectory")?,
                opt_timestamp(&options, "mtime")?,
                opt_number(&options, "mode")?.map(|n| n as u32),
            )
            .map_err(js_error)?;
        self.finish_entry(&options)
    }

    /// A builder holding every member of `archive`, which may be a volume set,
    /// ready to edit and write again. `preserve` keeps the source's format,
    /// settings and encryption, and refuses an archive whose settings can't be
    /// kept; otherwise it writes RAR 5 at level 3. Payloads are decoded and
    /// verified when the archive is written, held in memory, up to
    /// `maxStagedBytes` when given. With `preserve`, the files of a single
    /// non-solid archive keep their packed data instead, copied as it is
    /// written; an encrypted one only once the password is shown to open it.
    #[wasm_bindgen(js_name = fromArchive)]
    pub fn from_archive(
        archive: &RarFile,
        preserve: bool,
        password: Option<Password>,
        settings: JsValue,
        max_staged_bytes: Option<f64>,
    ) -> Result<RarBuilder, JsValue> {
        if archive.opening.start == VolumeStart::OnlyThis && archive.is_volume() {
            return Err(binding_error(
                "INVALID_OPTION",
                "an archive opened with start: \"only_this\" can't rewrite its volume set; open it without that",
            ));
        }
        let password = password_bytes(password)?.or_else(|| archive.opening.password.clone());
        let reading = archive.reading(password.clone(), &settings, None)?;
        let archives = reading.archive.parsed_volumes().map_err(js_error)?;
        let options = read_options(password.clone(), &settings)?;
        let options = options.legacy_name_encoding(reading.encoding);
        let options = options.as_read();
        let (first, later) = archives.split_first().expect("a file has a first volume");
        if preserve {
            let issues = first.rewrite_preservation_issues();
            if !issues.is_empty() {
                let way_through = if first.is_volume() {
                    "use preserve: false to rewrite the volume set as one RAR5 archive"
                } else {
                    "use preserve: false for explicit RAR5 conversion"
                };
                return Err(binding_error(
                    "UNSUPPORTED_FEATURE",
                    &format!(
                        "cannot preserve archive: {}; {way_through} (archive settings may be lost)",
                        issues.join("; ")
                    ),
                ));
            }
        }
        let (inner, payloads) = if preserve && later.is_empty() {
            first.rewrite_builder_copying(options)
        } else {
            first.rewrite_builder(later, options, preserve)
        }
        .map_err(js_error)?;
        Ok(Self {
            inner,
            resources: rars_rs::WriterResources::default(),
            rewrite: Some(Rewrite {
                archives,
                password,
                settings,
                payloads: payloads
                    .into_iter()
                    .map(|payload| (payload.id, payload))
                    .collect(),
                max_staged_bytes: max_staged_bytes.map(|limit| limit as u64),
            }),
        })
    }

    /// Each queued member's id, in the order they will be written. Ids stay
    /// with a member through renames.
    #[wasm_bindgen(js_name = memberIds)]
    pub fn member_ids(&self) -> Vec<u32> {
        self.inner.member_ids().map(|id| id as u32).collect()
    }

    /// The queued member names as stored, in the order they will be written.
    #[wasm_bindgen(js_name = rawNames, unchecked_return_type = "Uint8Array[]")]
    pub fn raw_names(&self) -> js_sys::Array {
        self.inner.names().map(js_sys::Uint8Array::from).collect()
    }

    /// Drop the member with id `id`.
    #[wasm_bindgen(js_name = removeId)]
    pub fn remove_id(&mut self, id: u32) -> Result<(), JsValue> {
        self.inner.remove_by_id(id as usize).map_err(js_error)?;
        if let Some(rewrite) = &mut self.rewrite {
            rewrite.payloads.remove(&(id as usize));
        }
        Ok(())
    }

    /// Rename the member with id `id` to the exact bytes `name`.
    #[wasm_bindgen(js_name = renameId)]
    pub fn rename_id(&mut self, id: u32, name: Vec<u8>) -> Result<(), JsValue> {
        self.inner.rename_by_id(id as usize, name).map_err(js_error)
    }

    /// Drop the member called `name`.
    pub fn remove(&mut self, name: &str) -> Result<(), JsValue> {
        self.inner.remove(name.as_bytes()).map_err(js_error)
    }

    /// Rename a queued member.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<(), JsValue> {
        self.inner
            .rename(from.as_bytes(), to.as_bytes().to_vec())
            .map_err(js_error)
    }

    /// The queued member names, in the order they will be written.
    #[wasm_bindgen(js_name = names)]
    pub fn names(&self) -> Vec<String> {
        self.inner
            .names()
            .map(|name| String::from_utf8_lossy(name).into_owned())
            .collect()
    }

    /// How many members are queued.
    #[wasm_bindgen(getter)]
    pub fn length(&self) -> usize {
        self.inner.len()
    }

    /// Encode the archive.
    ///
    /// This runs the compressor, which for a large input at a high level is
    /// seconds of work with no yielding. Call it from a worker if the page has
    /// to stay responsive.
    #[wasm_bindgen(js_name = toBytes)]
    pub fn to_bytes(
        &self,
        progress: Option<js_sys::Function>,
    ) -> Result<js_sys::Uint8Array, JsValue> {
        progress::watching(progress, || {
            self.with_payloads(|builder| self.to_bytes_reporting(builder))
        })
    }

    /// Encode the archive as a volume set, one `Uint8Array` per volume.
    /// Requires `volumeSize`.
    #[wasm_bindgen(js_name = toVolumes, unchecked_return_type = "Uint8Array[]")]
    pub fn to_volumes(&self, progress: Option<js_sys::Function>) -> Result<js_sys::Array, JsValue> {
        progress::watching(progress, || {
            self.with_payloads(|builder| self.to_volumes_reporting(builder))
        })
    }
}

impl RarBuilder {
    fn reporter() -> Option<&'static dyn rars_rs::WriteProgress> {
        progress::active().then_some(&progress::WriteReporter as &dyn rars_rs::WriteProgress)
    }

    /// Runs `write` on the builder, with a rewrite's payloads staged into a copy of it.
    fn with_payloads<T>(
        &self,
        write: impl FnOnce(&Builder) -> Result<T, JsValue>,
    ) -> Result<T, JsValue> {
        let Some(rewrite) = &self.rewrite else {
            return write(&self.inner);
        };
        let payloads: Vec<_> = rewrite.payloads.values().copied().collect();
        let limit = match rewrite.max_staged_bytes {
            Some(limit) => limit,
            None => rars_rs::rewrite_payload_bytes(&payloads).map_err(js_error)?,
        };
        let options = read_options(rewrite.password.clone(), &rewrite.settings)?;
        let mut builder = self.inner.clone();
        let raised = std::cell::RefCell::new(None);
        let (first, later) = rewrite
            .archives
            .split_first()
            .expect("a set has a first volume");
        let staged = first.with_rewrite_payloads(
            later,
            &payloads,
            options.as_read(),
            &rars_rs::RewriteStaging {
                directory: std::path::PathBuf::new(),
                max_staged_bytes: limit,
            },
            progress::active().then(|| {
                std::sync::Arc::new(progress::WriteReporter)
                    as std::sync::Arc<dyn rars_rs::WriteProgress>
            }),
            &mut builder,
            |builder| {
                write(builder).map_err(|error| {
                    *raised.borrow_mut() = Some(error);
                    rars_rs::Error::WriterFailure("rewrite output failed")
                })
            },
        );
        if let Some(error) = raised.into_inner() {
            return Err(error);
        }
        staged.map_err(js_error)
    }

    fn to_bytes_reporting(&self, builder: &Builder) -> Result<js_sys::Uint8Array, JsValue> {
        let output = builder
            .to_output(&self.resources, Self::reporter())
            .map_err(js_error)?;
        output
            .copy_with(|bytes| js_sys::Uint8Array::from(bytes))
            .map_err(js_error)
    }

    fn to_volumes_reporting(&self, builder: &Builder) -> Result<js_sys::Array, JsValue> {
        if builder.format().family() != rars_rs::ArchiveFamily::Rar50Plus {
            return Ok(builder
                .build_volumes_with_resources(&self.resources, Self::reporter())
                .map_err(js_error)?
                .iter()
                .map(|volume| js_sys::Uint8Array::from(volume.as_slice()))
                .collect());
        }
        let volumes = builder
            .to_volume_output(&self.resources, Self::reporter())
            .map_err(js_error)?;
        volumes
            .copy_with(|volumes| {
                volumes
                    .iter()
                    .map(|volume| js_sys::Uint8Array::from(volume.as_bytes()))
                    .collect()
            })
            .map_err(js_error)
    }
}

/// Rebuild a damaged archive from its recovery record, returning the repaired
/// bytes. Throws when the archive has no recovery record, or when the damage is
/// past what the record covers.
#[wasm_bindgen(js_name = repair)]
pub fn repair(data: Vec<u8>, password: Option<Password>) -> Result<Vec<u8>, JsValue> {
    let password = password_bytes(password)?;
    repair_core(data, password)
        .map(|result| result.data)
        .map_err(js_error)
}

fn repair_core(
    data: Vec<u8>,
    password: Option<Vec<u8>>,
) -> rars_rs::Result<rars_rs::RecoveryRepairResult> {
    let mut options = ReadOptions::new();
    if let Some(password) = password {
        options = options.password(password);
    }
    rars_rs::repair_with_options(data, options)
}

#[wasm_bindgen]
pub struct RepairReport {
    inner: rars_rs::RecoveryRepairReport,
}

#[wasm_bindgen]
impl RepairReport {
    #[wasm_bindgen(getter)]
    pub fn changed(&self) -> bool {
        self.inner.changed
    }
    #[wasm_bindgen(getter, js_name = dataRepaired)]
    pub fn data_repaired(&self) -> bool {
        self.inner.data_repaired
    }
    #[wasm_bindgen(getter, js_name = recoveryRecordRebuilt)]
    pub fn recovery_record_rebuilt(&self) -> bool {
        self.inner.recovery_record_rebuilt
    }
    #[wasm_bindgen(getter, js_name = endRecordRebuilt)]
    pub fn end_record_rebuilt(&self) -> bool {
        self.inner.end_record_rebuilt
    }
    #[wasm_bindgen(getter, js_name = availableRecoveryShards)]
    pub fn available_recovery_shards(&self) -> Option<f64> {
        self.inner.available_recovery_shards.map(|v| v as f64)
    }
    #[wasm_bindgen(getter, js_name = expectedRecoveryShards)]
    pub fn expected_recovery_shards(&self) -> Option<f64> {
        self.inner.expected_recovery_shards.map(|v| v as f64)
    }
}

#[wasm_bindgen]
pub struct RepairResult {
    data: Vec<u8>,
    report: RepairReport,
}

#[wasm_bindgen]
impl RepairResult {
    #[wasm_bindgen(getter)]
    pub fn data(&self) -> Vec<u8> {
        self.data.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn report(&self) -> RepairReport {
        RepairReport {
            inner: self.report.inner,
        }
    }
}

#[wasm_bindgen(js_name = repairDetailed)]
pub fn repair_detailed(data: Vec<u8>, password: Option<Password>) -> Result<RepairResult, JsValue> {
    let password = password_bytes(password)?;
    let result = repair_core(data, password).map_err(js_error)?;
    Ok(RepairResult {
        data: result.data,
        report: RepairReport {
            inner: result.report,
        },
    })
}

/// Rebuilds a volume set from its recovery volumes, given one file at a time.
#[wasm_bindgen]
#[derive(Default)]
pub struct VolumeRepair {
    inner: rars_rs::VolumeRepair,
}

#[wasm_bindgen]
impl VolumeRepair {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a volume or a recovery volume, with its file name if it has one.
    pub fn add(&mut self, name: Option<String>, data: Vec<u8>) -> Result<(), JsValue> {
        self.inner
            .add(name.as_deref().map(std::path::Path::new), data)
            .map_err(js_error)
    }

    /// The file names of the repaired set, in order.
    pub fn names(&self) -> Result<Vec<String>, JsValue> {
        (0..self.inner.volume_count().map_err(js_error)?)
            .map(|index| self.inner.volume_name(index).map_err(js_error))
            .collect()
    }

    /// The volumes an older, longer set would leave past the repaired one, as
    /// `leftoverVolumes` finds them, and those it replaces under another case of
    /// their names. `given` is what `identify` returns for the files added.
    pub fn leftovers(
        &self,
        given: Vec<String>,
        files: Vec<String>,
        identify: js_sys::Function,
        read: js_sys::Function,
    ) -> Result<Vec<String>, JsValue> {
        let total = self.inner.volume_count().map_err(js_error)?;
        let name = |index| self.inner.volume_name(index).ok().map(Into::into);
        let given = given.into_iter().collect();
        JsFolder::new(files, identify, read).leftovers(name, total, None, &given)
    }

    /// The recovery volumes too damaged to use, by their place among the files added.
    #[wasm_bindgen(js_name = damagedRecovery)]
    pub fn damaged_recovery(&self) -> Vec<u32> {
        self.inner
            .damaged_recovery()
            .iter()
            .map(|&(index, _)| index as u32)
            .collect()
    }

    /// Every volume of the set in order, as `{ name, state, data }`.
    pub fn repair(&self) -> Result<js_sys::Array, JsValue> {
        let names = self.names()?;
        let volumes = js_sys::Array::new();
        self.inner
            .repair_to(|repaired| {
                let volume = js_sys::Object::new();
                set_error_field(&volume, "name", &names[repaired.index].as_str().into());
                set_error_field(&volume, "state", &repaired.state.name().into());
                let data = js_sys::Uint8Array::from(repaired.data);
                set_error_field(&volume, "data", &data);
                volumes.push(&volume);
                Ok(())
            })
            .map_err(js_error)?;
        Ok(volumes)
    }
}

/// A password is either a string, encoded as UTF-8, or the raw bytes. RAR 5
/// stores UTF-8, so a string is the normal case; the byte form is for the older
/// formats, where the password is whatever bytes the original writer used and
/// no encoding is recorded.
fn password_bytes(password: Option<Password>) -> Result<Option<Vec<u8>>, JsValue> {
    let Some(password) = password else {
        return Ok(None);
    };
    let value: JsValue = password.into();
    if let Some(text) = value.as_string() {
        return Ok(Some(text.into_bytes()));
    }
    if value.is_instance_of::<js_sys::Uint8Array>() {
        return Ok(Some(js_sys::Uint8Array::unchecked_from_js(value).to_vec()));
    }
    Err(binding_error(
        "INVALID_OPTION",
        "password must be a string or Uint8Array",
    ))
}

/// Read `key` off a plain JS object, treating a missing object and a missing
/// key alike. Everything the options types accept is optional, so this is the
/// only shape of lookup the bindings need.
fn opt_value(options: &JsValue, key: &str) -> Result<JsValue, JsValue> {
    if options.is_undefined() || options.is_null() {
        return Ok(JsValue::UNDEFINED);
    }
    js_sys::Reflect::get(options, &JsValue::from_str(key))
}

fn opt_bool(options: &JsValue, key: &str) -> Result<bool, JsValue> {
    Ok(opt_value(options, key)?.is_truthy())
}

fn opt_number(options: &JsValue, key: &str) -> Result<Option<f64>, JsValue> {
    let value = opt_value(options, key)?;
    if value.is_undefined() || value.is_null() {
        return Ok(None);
    }
    value
        .as_f64()
        .map(Some)
        .ok_or_else(|| binding_error("INVALID_OPTION", &format!("{key} must be a number")))
}

/// Unix seconds, possibly fractional, as a timestamp; refuses what isn't one.
fn opt_timestamp(options: &JsValue, key: &str) -> Result<Option<rars_rs::Timestamp>, JsValue> {
    let Some(seconds) = opt_number(options, key)? else {
        return Ok(None);
    };
    if !seconds.is_finite() || seconds.abs() >= 1e19 {
        return Err(binding_error(
            "INVALID_OPTION",
            &format!("{key} must be Unix seconds"),
        ));
    }
    let whole = seconds.floor();
    // Split first: a double can't hold the nanoseconds of a far-off time. Outside
    // 1970 to 2106 a time is stored in steps of 100 nanoseconds.
    let step = if (0.0..=f64::from(u32::MAX)).contains(&whole) {
        1.0
    } else {
        100.0
    };
    let nanoseconds = ((seconds - whole) * 1e9 / step).round() * step;
    rars_rs::Timestamp::from_unix_nanoseconds(whole as i128 * 1_000_000_000 + nanoseconds as i128)
        .map(Some)
        .ok_or_else(|| binding_error("INVALID_OPTION", &format!("{key} is out of range")))
}

fn opt_string(options: &JsValue, key: &str) -> Result<Option<String>, JsValue> {
    let value = opt_value(options, key)?;
    if value.is_undefined() || value.is_null() {
        return Ok(None);
    }
    value
        .as_string()
        .map(Some)
        .ok_or_else(|| binding_error("INVALID_OPTION", &format!("{key} must be a string")))
}

/// Passwords and comments take either a string or raw bytes. A string is
/// encoded as UTF-8, which is what a RAR 5 archive stores; the byte form is
/// there for the older formats, where the password is whatever bytes the
/// original writer used.
fn opt_bytes(options: &JsValue, key: &str) -> Result<Option<Vec<u8>>, JsValue> {
    let value = opt_value(options, key)?;
    if value.is_undefined() || value.is_null() {
        return Ok(None);
    }
    if let Some(text) = value.as_string() {
        return Ok(Some(text.into_bytes()));
    }
    if value.is_instance_of::<js_sys::Uint8Array>() {
        let array = js_sys::Uint8Array::unchecked_from_js(value);
        return Ok(Some(array.to_vec()));
    }
    Err(binding_error(
        "INVALID_OPTION",
        &format!("{key} must be a string or Uint8Array"),
    ))
}

fn read_limit(settings: &JsValue, key: &str) -> Result<Option<u64>, JsValue> {
    let value = opt_value(settings, key)?;
    if value.is_undefined() || value.is_null() {
        return Ok(None);
    }
    let invalid = || {
        binding_error(
            "INVALID_OPTION",
            &format!("{key} must be a nonnegative safe integer or a bigint through 2**64 - 1"),
        )
    };
    if let Some(number) = value.as_f64() {
        if number.is_finite()
            && number.fract() == 0.0
            && (0.0..=9_007_199_254_740_991.0).contains(&number)
        {
            return Ok(Some(number as u64));
        }
        return Err(invalid());
    }
    let bigint = value.dyn_into::<js_sys::BigInt>().map_err(|_| invalid())?;
    u64::try_from(bigint).map(Some).map_err(|_| invalid())
}

/// Which of a set's volumes the archive was opened to read; `set` unless `settings` says.
fn volume_start(settings: &JsValue) -> Result<VolumeStart, JsValue> {
    let start = opt_value(settings, "start")?;
    if start.is_null() || start.is_undefined() {
        return Ok(VolumeStart::Set);
    }
    match start.as_string().as_deref() {
        Some("set") => Ok(VolumeStart::Set),
        Some("here") => Ok(VolumeStart::Here),
        Some("only_this") => Ok(VolumeStart::OnlyThis),
        _ => Err(binding_error(
            "INVALID_OPTION",
            "start must be \"set\", \"here\" or \"only_this\"",
        )),
    }
}

fn name_encoding(settings: &JsValue) -> Result<Option<LegacyNameEncoding>, JsValue> {
    let encoding = opt_value(settings, "legacyNameEncoding")?;
    if encoding.is_null() || encoding.is_undefined() {
        return Ok(None);
    }
    let encoding = encoding
        .as_string()
        .ok_or_else(|| binding_error("INVALID_OPTION", "legacyNameEncoding must be a string"))?;
    encoding.parse().map(Some).map_err(js_error)
}

fn read_options(
    password: Option<Vec<u8>>,
    settings: &JsValue,
) -> Result<ReadOptions<'static>, JsValue> {
    let options = ReadOptions::new()
        .legacy_name_encoding(name_encoding(settings)?)
        .max_header_count(read_limit(settings, "maxHeaderCount")?)
        .max_header_bytes(read_limit(settings, "maxHeaderBytes")?)
        .max_member_output_bytes(read_limit(settings, "maxMemberOutputBytes")?)
        .max_total_output_bytes(read_limit(settings, "maxTotalOutputBytes")?)
        .max_reader_workspace_bytes(read_limit(settings, "maxReaderWorkspaceBytes")?)
        .max_rar50_dictionary_bytes(read_limit(settings, "maxRar50DictionaryBytes")?)
        .max_rar50_buffered_member_bytes(read_limit(settings, "maxRar50BufferedMemberBytes")?)
        .rar3_vm_programs(opt_bool(settings, "allowRar3VmPrograms")?)
        .salvage(opt_bool(settings, "salvage")?);
    Ok(match password {
        Some(password) => options.password(password),
        None => options,
    })
}

// This export exists only in the test engine built by coverage-wasm.py.
// It exercises private error conversion in a real JavaScript host without
// requiring browser-only types to work in native Rust unit tests.
#[cfg(test)]
mod host_tests {
    #[test]
    fn duplicate_name_metadata_selects_the_last_entry() {
        let mut builder = rars_rs::Builder::new(rars_rs::ArchiveVersion::Rar50)
            .store(true)
            .allow_duplicate_names(true);
        for payload in [b"first".as_slice(), b"second".as_slice()] {
            builder
                .add_bytes(b"same".to_vec(), payload.to_vec(), None, None)
                .unwrap();
        }
        let archive = rars_rs::Archive::open(builder.to_bytes().unwrap()).unwrap();
        let file = super::RarFile::list(archive, super::Opening::default()).unwrap();
        assert_eq!(file.get_info("same").unwrap().size, 6.0);
    }

    #[test]
    fn binding_preserves_rar5_member_solid_flags() {
        for version in [
            rars_rs::ArchiveVersion::Rar50,
            rars_rs::ArchiveVersion::Rar70,
        ] {
            let mut builder = rars_rs::Builder::new(version).solid(true);
            for name in [b"first".as_slice(), b"second".as_slice()] {
                builder
                    .add_bytes(name.to_vec(), b"repeated payload ".repeat(4), None, None)
                    .unwrap();
            }
            let archive = rars_rs::Archive::open(builder.to_bytes().unwrap()).unwrap();
            let file = super::RarFile::list(archive, super::Opening::default()).unwrap();
            let flags: Vec<_> = file.infos.iter().map(|info| info.solid).collect();
            assert_eq!(flags, [false, true], "{version:?}");
        }
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen::prelude::wasm_bindgen(js_name = __testErrorRecords)]
    pub fn error_records() -> js_sys::Array {
        use rars_rs::Error;
        let limit = 9_007_199_254_740_993;
        let required = u64::MAX;
        let used = 17;
        let errors = [
            Error::Codec(rars_rs::codec::Error::WorkspaceLimitExceeded(Box::new(
                rars_rs::codec::WorkspaceLimitError {
                    limit,
                    required,
                    used,
                },
            ))),
            Error::LimitExceeded(
                rars_rs::LimitDetail::new(rars_rs::LimitKind::Memory, limit, required)
                    .with_dictionary_size(used),
            ),
            Error::LimitExceeded(
                rars_rs::LimitDetail::new(rars_rs::LimitKind::TotalOutput, limit, required)
                    .with_used(used),
            ),
            Error::LimitExceeded(rars_rs::LimitDetail::new(
                rars_rs::LimitKind::MemberOutput,
                limit,
                required,
            )),
            Error::LimitExceeded(rars_rs::LimitDetail::new(
                rars_rs::LimitKind::HeaderBytes,
                limit,
                required,
            )),
            Error::LimitExceeded(rars_rs::LimitDetail::new(
                rars_rs::LimitKind::Rar50Dictionary,
                limit,
                required,
            )),
            Error::LimitExceeded(rars_rs::LimitDetail::new(
                rars_rs::LimitKind::Rar50BufferedDecode,
                limit,
                required,
            )),
            Error::LimitExceeded(rars_rs::LimitDetail::new(
                rars_rs::LimitKind::HeaderCount,
                limit,
                required,
            )),
            Error::from(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
            Error::Rar5Recovery(rars_rs::recovery::rar5::Error::Io(
                std::io::ErrorKind::BrokenPipe,
            )),
        ];
        errors
            .into_iter()
            .map(|error| {
                let wrapped = Error::InVolume {
                    index: 2,
                    source: Box::new(
                        error
                            .at_entry(vec![0xff, 0, 1], "reading")
                            .at_archive_offset(usize::MAX),
                    ),
                };
                super::js_error(wrapped)
            })
            .collect()
    }
}
