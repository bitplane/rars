//! Internal WebAssembly engine for the `@bitplane/rars` worker API.
//!
//! These exports are deliberately low level and live inside package-managed
//! workers. The supported JavaScript surface is the asynchronous TypeScript
//! facade assembled by `scripts/build-npm.sh`; wasm-bindgen classes are not
//! exposed from the npm package.

use rars_rs::extract_engine::{walk_selected_volumes, walk_volumes, VolumeSet};
use rars_rs::filename::LegacyNameEncoding;
use rars_rs::{ArchiveVersion, Builder};
use wasm_bindgen::prelude::*;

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

/// The name of the first volume of the set in which `name` is a later one, from the names in
/// its folder; undefined when it is not there, or a volume between them isn't. One that isn't
/// named `.rar` may be some other program.
#[wasm_bindgen(js_name = firstVolumeName)]
pub fn first_volume_name(name: &str, files: Vec<String>) -> Option<String> {
    let files = files.into_iter().map(Into::into);
    rars_rs::volume_name::find_first_among(std::path::Path::new(name), files)
        .map(|first| first.to_string_lossy().into_owned())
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
    // Python's errors carry it as `volume_index`.
    if let Some(index) = error.volume_index() {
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

    /// Whether the member continues into the next volume.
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
    archives: Vec<rars_rs::ParsedFile>,
    password: Option<Vec<u8>>,
    infos: Vec<RarInfo>,
    encoding: Option<LegacyNameEncoding>,
    detect_encoding: bool,
    /// Each member's first part: its volume, and its index within that volume.
    places: Vec<(usize, usize)>,
    /// The split members `salvage` or `start` left out, as part of each is in a volume not read.
    incomplete: Vec<Incomplete>,
    start: rars_rs::VolumeStart,
    /// Whether the member `start` left out goes on past the first volume.
    cut_goes_on: bool,
}

/// A split member left out of a volume set, as part of it is in a volume that isn't read.
#[derive(Clone)]
struct Incomplete {
    name: String,
    name_bytes: Vec<u8>,
    volume_index: usize,
    missing: &'static str,
}

/// Returns the member that began before `volumes`, and whether it goes on past the first of them.
fn drop_cut_start(
    volumes: &mut [rars_rs::ParsedFile],
    encoding: Option<rars_rs::filename::LegacyNameEncoding>,
) -> rars_rs::Result<(Vec<Incomplete>, bool)> {
    let first = volumes[0].members().next();
    let Some(cut) = first.filter(|member| member.meta.is_split_before) else {
        return Ok((Vec::new(), false));
    };
    let name = String::from_utf8_lossy(&cut.decoded_name(encoding)?).into_owned();
    let goes_on = rars_rs::drop_leading_fragment(&mut volumes[0]);
    let ends = !goes_on
        || volumes[1..]
            .iter_mut()
            .any(|volume| !rars_rs::drop_leading_fragment(volume));
    let cut = Incomplete {
        name,
        name_bytes: cut.meta.name,
        volume_index: 0,
        missing: if ends { "start" } else { "both" },
    };
    Ok((vec![cut], goes_on))
}

/// Returns the members left out, and whether the one that `start` cut goes on past the first volume.
fn leave_out(
    volumes: &mut [rars_rs::ParsedFile],
    options: rars_rs::ArchiveReadOptions<'_>,
    start: rars_rs::VolumeStart,
    encoding: Option<rars_rs::filename::LegacyNameEncoding>,
) -> rars_rs::Result<(Vec<Incomplete>, bool)> {
    if options.salvage {
        return Ok((drop_incomplete(volumes, encoding)?, false));
    }
    match start {
        rars_rs::VolumeStart::Here => drop_cut_start(volumes, encoding),
        _ => Ok((Vec::new(), false)),
    }
}

/// Under salvage, leaves out the members `volumes` hold only part of, so the rest read
/// as a whole set, and returns them in archive order.
fn drop_incomplete(
    volumes: &mut [rars_rs::ParsedFile],
    encoding: Option<rars_rs::filename::LegacyNameEncoding>,
) -> rars_rs::Result<Vec<Incomplete>> {
    // Only a volume's first or last member can be incomplete; name it as `entries` would.
    let mut names = std::collections::HashMap::new();
    for (index, volume) in volumes.iter().enumerate() {
        for member in volume.members().take(1).chain(volume.members().last()) {
            let name = String::from_utf8_lossy(&member.decoded_name(encoding)?).into_owned();
            names.insert((index, member.meta.name.clone()), name);
        }
    }
    Ok(rars_rs::drop_incomplete_members(volumes)
        .into_iter()
        .map(|member| Incomplete {
            name: names
                .remove(&(member.volume, member.name.clone()))
                .unwrap_or_else(|| String::from_utf8_lossy(&member.name).into_owned()),
            name_bytes: member.name,
            volume_index: member.volume,
            missing: match member.missing {
                rars_rs::MissingPart::Start => "start",
                rars_rs::MissingPart::End => "end",
                _ => "both",
            },
        })
        .collect())
}

#[wasm_bindgen]
impl RarFile {
    /// Parse `data` as an archive. The headers are read now and the member
    /// data is decoded on demand, so opening a large archive is cheap.
    ///
    /// A password is needed here only when the archive's headers are
    /// encrypted; for encrypted data in plain headers, pass it to `read`
    /// instead.
    #[wasm_bindgen(constructor)]
    pub fn new(
        data: Vec<u8>,
        password: Option<Password>,
        settings: JsValue,
    ) -> Result<RarFile, JsValue> {
        let password = password_bytes(password)?;
        let options = read_options(password.as_deref(), &settings)?;
        let mut archives =
            vec![rars_rs::ArchiveReader::read_owned_with_options(data, options).map_err(js_error)?];
        let detect_encoding = options.legacy_name_encoding == Some(LegacyNameEncoding::Detect);
        let encoding = if detect_encoding {
            rars_rs::detect_volume_legacy_name_encoding(&archives)
        } else {
            options.legacy_name_encoding
        };
        // A volume on its own reads as a lone archive once its split members are gone.
        let start = volume_start(&settings)?;
        let (incomplete, cut_goes_on) =
            leave_out(&mut archives, options, start, encoding).map_err(js_error)?;
        let infos = archives[0]
            .members()
            .map(|member| info_with_encoding(member, encoding))
            .collect::<rars_rs::Result<Vec<_>>>()
            .map_err(js_error)?;
        let places = (0..infos.len()).map(|index| (0, index)).collect();
        Ok(Self {
            archives,
            password,
            infos,
            encoding,
            detect_encoding,
            places,
            incomplete,
            start,
            cut_goes_on,
        })
    }

    /// Parse an ordered set of archive volumes.
    #[wasm_bindgen(js_name = openVolumes)]
    pub fn open_volumes(
        volumes: js_sys::Array,
        password: Option<Password>,
        settings: JsValue,
    ) -> Result<RarFile, JsValue> {
        let password = password_bytes(password)?;
        let options = read_options(password.as_deref(), &settings)?;
        let mut session = rars_rs::read_session::ReadSession::new(options);
        let mut archives = Vec::with_capacity(volumes.length() as usize);
        for (index, value) in volumes.iter().enumerate() {
            if !value.is_instance_of::<js_sys::Uint8Array>() {
                return Err(binding_error(
                    "INVALID_OPTION",
                    "each volume must be a Uint8Array",
                ));
            }
            let data = js_sys::Uint8Array::unchecked_from_js(value).to_vec();
            archives.push(session.read_owned(data).map_err(|error| match index {
                0 => js_error(error),
                _ => js_error(rars_rs::Error::InVolume {
                    index,
                    source: Box::new(error),
                }),
            })?);
        }
        let detect_encoding = options.legacy_name_encoding == Some(LegacyNameEncoding::Detect);
        let encoding = if detect_encoding {
            rars_rs::detect_volume_legacy_name_encoding(&archives)
        } else {
            options.legacy_name_encoding
        };
        // A salvaged set may begin late or end early: what it holds only part of is left out.
        let start = volume_start(&settings)?;
        let (incomplete, cut_goes_on) =
            leave_out(&mut archives, options, start, encoding).map_err(js_error)?;
        // A member starts in the volume holding its first part.
        let places: Vec<(usize, usize)> = archives
            .iter()
            .enumerate()
            .flat_map(|(volume, archive)| {
                archive
                    .members()
                    .enumerate()
                    .filter(|(_, member)| !member.meta.is_split_before)
                    .map(move |(index, _)| (volume, index))
            })
            .collect();
        let infos = rars_rs::volume_members(&archives)
            .map_err(js_error)?
            .into_iter()
            .zip(places.iter().map(|&(volume, _)| volume))
            .map(|(member, volume_index)| {
                info_with_encoding(member, encoding).map(|info| RarInfo {
                    volume_index,
                    ..info
                })
            })
            .collect::<rars_rs::Result<Vec<_>>>()
            .map_err(js_error)?;
        Ok(Self {
            archives,
            password,
            infos,
            encoding,
            detect_encoding,
            places,
            incomplete,
            start,
            cut_goes_on,
        })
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
    pub fn truncation(&self) -> JsValue {
        use rars_rs::TruncatedBlock as Block;
        let Some((volume_index, truncation)) = self
            .archives
            .iter()
            .enumerate()
            .find_map(|(index, volume)| volume.truncation().map(|cut| (index, cut)))
        else {
            return JsValue::UNDEFINED;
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
        record.into()
    }

    /// The damaged headers salvage read past, in file order: `{ kind, offset,
    /// volumeIndex, message }`, `kind` one of `checksum`, `droppedRecord`,
    /// `unreadable`, `resynced` or `quickOpenCopy`.
    #[wasm_bindgen(js_name = headerDamage)]
    pub fn header_damage(&self) -> js_sys::Array {
        use rars_rs::HeaderDamageKind as Kind;
        let list = js_sys::Array::new();
        for (volume_index, volume) in self.archives.iter().enumerate() {
            for damage in volume.header_damage() {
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
        }
        list
    }

    /// The split members salvage left out of a volume set, in archive order:
    /// `{ name, nameBytes, volumeIndex, missing }`, `missing` one of `start`, `end`
    /// or `both`.
    #[wasm_bindgen(js_name = incompleteMembers)]
    pub fn incomplete_members(&self) -> js_sys::Array {
        let list = js_sys::Array::new();
        for member in &self.incomplete {
            let record = js_sys::Object::new();
            set_error_field(&record, "name", &member.name.as_str().into());
            set_error_field(
                &record,
                "nameBytes",
                &js_sys::Uint8Array::from(member.name_bytes.as_slice()),
            );
            set_error_field(&record, "volumeIndex", &(member.volume_index as f64).into());
            set_error_field(&record, "missing", &member.missing.into());
            list.push(&record);
        }
        list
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
        self.infos
            .iter()
            .rev()
            .find(|info| info.name == name.as_bytes())
            .cloned()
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
        let password = password_bytes(password)?.or_else(|| self.password.clone());
        let options = read_options(password.as_deref(), &settings)?;
        let found = if let Some(index) = self
            .infos
            .iter()
            .rposition(|info| info.name == name.as_bytes())
        {
            if self.archives.len() == 1 {
                self.archives[0].read_member_at_with_options(index, options)
            } else {
                rars_rs::read_volume_member_at_with_options(&self.archives, index, options)
            }
        } else {
            Ok(None)
        };
        found.map_err(js_error)?.ok_or_else(|| {
            js_error(rars_rs::Error::EntryNotFound.at_entry(name.as_bytes().to_vec(), "reading"))
        })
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
        self.refuse_cut_start(opt_bool(&settings, "salvage")?, |at| at == index)?;
        self.refuse_continued(&[index])?;
        let missing = || {
            binding_error(
                "ENTRY_NOT_FOUND",
                &format!("no such archive entry index: {index}"),
            )
        };
        if member_error.is_some() {
            let data =
                self.read_reporting(&[index], password, &settings, progress, member_error)?;
            return data.into_iter().next().flatten().ok_or_else(missing);
        }
        let password = password_bytes(password)?.or_else(|| self.password.clone());
        if progress.is_some() && self.archives.len() == 1 {
            let options = read_options(password.as_deref(), &settings)?;
            let data = progress::watching(progress, || {
                read_counted(&self.archives[0], &[index], options)
            })
            .map_err(js_error)?;
            return data.into_iter().next().flatten().ok_or_else(missing);
        }
        let found = if self.archives.len() == 1 {
            self.archives[0]
                .read_member_at_with_options(index, read_options(password.as_deref(), &settings)?)
        } else {
            rars_rs::read_volume_member_at_with_options(
                &self.archives,
                index,
                read_options(password.as_deref(), &settings)?,
            )
        };
        found.map_err(js_error)?.ok_or_else(missing)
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
        let indices: Vec<usize> = indices.into_iter().map(|index| index as usize).collect();
        self.refuse_cut_start(opt_bool(&settings, "salvage")?, |at| indices.contains(&at))?;
        self.refuse_continued(&indices)?;
        let data = if member_error.is_some() {
            self.read_reporting(&indices, password, &settings, progress, member_error)?
        } else {
            let password = password_bytes(password)?.or_else(|| self.password.clone());
            let options = read_options(password.as_deref(), &settings)?;
            if progress.is_some() && self.archives.len() == 1 {
                progress::watching(progress, || {
                    read_counted(&self.archives[0], &indices, options)
                })
            } else if self.archives.len() == 1 {
                self.archives[0].read_members_at_with_options(&indices, options)
            } else {
                rars_rs::read_volume_members_at_with_options(&self.archives, &indices, options)
            }
            .map_err(js_error)?
        };
        let results = js_sys::Array::new();
        for (index, bytes) in indices.into_iter().zip(data) {
            let bytes = bytes.ok_or_else(|| {
                binding_error(
                    "ENTRY_NOT_FOUND",
                    &format!("no file payload at archive entry index: {index}"),
                )
            })?;
            results.push(&js_sys::Uint8Array::from(bytes.as_slice()));
        }
        Ok(results)
    }

    /// Decode every member and discard the bytes, throwing on the first
    /// checksum failure or wrong password. Given `nextVolume`, the set's later
    /// volumes are each pulled from it as needed, until it returns undefined.
    /// Given `memberError`, each member that fails is reported to it instead,
    /// and the call carries on.
    pub fn test(
        &self,
        password: Option<Password>,
        settings: JsValue,
        progress: Option<js_sys::Function>,
        next_volume: Option<js_sys::Function>,
        member_error: Option<js_sys::Function>,
    ) -> Result<(), JsValue> {
        let password = password_bytes(password)?.or_else(|| self.password.clone());
        let mut options = read_options(password.as_deref(), &settings)?;
        self.refuse_cut_start(options.salvage, |_| true)?;
        let mut next_volume = next_volume;
        let volumes = self.resolve_call_encoding(&mut options, &mut next_volume)?;
        let report =
            member_errors::Reporting::start(member_error, options.legacy_name_encoding, false);
        let options = report
            .as_ref()
            .map_or(options, |report| report.handling(options));
        let fed = next_volume.is_some();
        let archives = volumes.as_deref().unwrap_or(&self.archives);
        let mut result = self.test_with(archives, options, progress, next_volume);
        if result.is_ok() && !fed {
            let end = self.check_end(volumes.as_deref(), options.salvage);
            result = end.map_err(js_error);
        }
        if let Some(report) = report {
            report.finish()?;
        }
        result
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
        let password = password_bytes(password)?.or_else(|| self.password.clone());
        self.archives[0]
            .comment_with_options(read_options(password.as_deref(), &settings)?)
            .map_err(js_error)
    }

    /// The comment attached to the member at `index`, or `undefined` when it has none.
    #[wasm_bindgen(js_name = readMemberComment)]
    pub fn read_member_comment(
        &self,
        index: usize,
        password: Option<Password>,
        settings: JsValue,
    ) -> Result<Option<Vec<u8>>, JsValue> {
        let &(volume, index_in_volume) = self.places.get(index).ok_or_else(|| {
            binding_error(
                "ENTRY_NOT_FOUND",
                &format!("no such archive entry index: {index}"),
            )
        })?;
        let password = password_bytes(password)?.or_else(|| self.password.clone());
        self.archives[volume]
            .member_comment_at_with_options(
                index_in_volume,
                read_options(password.as_deref(), &settings)?,
            )
            .map_err(js_error)
    }

    /// The raw target of the link at `index`; it is read from the headers and never followed.
    #[wasm_bindgen(js_name = readLink)]
    pub fn read_link(
        &self,
        index: usize,
        password: Option<Password>,
        settings: JsValue,
    ) -> Result<Vec<u8>, JsValue> {
        let &(volume, index_in_volume) = self.places.get(index).ok_or_else(|| {
            binding_error(
                "ENTRY_NOT_FOUND",
                &format!("no such archive entry index: {index}"),
            )
        })?;
        let password = password_bytes(password)?.or_else(|| self.password.clone());
        let options = read_options(password.as_deref(), &settings)?;
        let archive = &self.archives[volume];
        let member = archive
            .members()
            .nth(index_in_volume)
            .ok_or_else(|| binding_error("ENTRY_NOT_FOUND", "no such archive entry"))?;
        if member.is_legacy_unix_symlink() {
            return archive
                .legacy_symlink_target_at_with_options(index_in_volume, options)
                .map_err(js_error)?
                .ok_or_else(|| binding_error("INVALID_ARCHIVE", "link has no target"));
        }
        if !member.meta.is_redirection {
            return Err(binding_error(
                "INVALID_OPTION",
                &format!(
                    "{} is not a link",
                    String::from_utf8_lossy(&member.meta.name)
                ),
            ));
        }
        member
            .readable_redirection()
            .map(|link| link.target_name.clone())
            .ok_or_else(|| {
                binding_error(
                    "UNSUPPORTED_FEATURE",
                    "member is a kind of link rars cannot read",
                )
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
        next_volume: Option<js_sys::Function>,
        progress: Option<js_sys::Function>,
        member_error: Option<js_sys::Function>,
        keep_broken: bool,
    ) -> Result<(), JsValue> {
        use member_errors::{Ended, Ending};
        use rars_rs::{ExtractedLink, SymlinkPolicy};
        use std::cell::RefCell;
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
        use std::collections::HashSet;
        use std::rc::Rc;
        let password = password_bytes(password)?.or_else(|| self.password.clone());
        let mut options = read_options(password.as_deref(), &settings)?;
        let mut next_volume = next_volume;
        let volumes = self.resolve_call_encoding(&mut options, &mut next_volume)?;
        let report = member_errors::Reporting::start(
            member_error,
            options.legacy_name_encoding,
            keep_broken,
        );
        let options = report
            .as_ref()
            .map_or(options, |report| report.handling(options));
        let ending = Ending::start();
        let options = ending.watching(options);
        let selected: Option<HashSet<usize>> =
            indices.map(|indices| indices.into_iter().map(|index| index as usize).collect());
        let chosen = |index: usize| selected.as_ref().is_none_or(|set| set.contains(&index));
        self.refuse_cut_start(options.salvage, chosen)?;
        // Later volumes still to arrive have members not listed yet.
        let total = (next_volume.is_none() && volumes.is_none()).then(|| {
            self.infos
                .iter()
                .enumerate()
                .filter(|&(index, info)| chosen(index) && !info.link && !info.directory)
                .map(|(_, info)| info.size as u64)
                .sum()
        });
        let archives = volumes.as_deref().unwrap_or(&self.archives);
        let cut_goes_on = self.cut_goes_on;
        let fed = next_volume.is_some();
        let family = archives[0].family();
        let encoding = options.legacy_name_encoding;
        // The host Node runs on, which this build can't tell.
        let rules = if posix {
            rars_rs::filename::NameRules::ANY
        } else {
            rars_rs::filename::NameRules::WINDOWS
        };
        let tree = JsTree(read_link);
        let raised: RefCell<Option<JsValue>> = RefCell::new(None);
        let skipped_symlinks: RefCell<HashSet<String>> = RefCell::default();
        // The entry and its bytes.
        type Pending = (JsValue, Rc<RefCell<Vec<u8>>>);
        let pending: RefCell<Option<Pending>> = RefCell::new(None);
        let hand_over = |entry: &JsValue, bytes: &JsValue| -> rars_rs::Result<()> {
            if let Err(error) = deliver.call2(&JsValue::NULL, entry, bytes) {
                *raised.borrow_mut() = Some(error);
                return Err(rars_rs::Error::InvalidArgument("extraction output failed"));
            }
            Ok(())
        };
        // Hands over the entry before, once it has ended.
        let flush = || -> rars_rs::Result<()> {
            let ended = ending.take();
            let Some((entry, buffer)) = pending.borrow_mut().take() else {
                return Ok(());
            };
            match ended {
                Some(Ended::Verified) => {}
                Some(Ended::KeptBroken) => set_error_field(&entry, "broken", &true.into()),
                Some(Ended::Failed) | None => return Ok(()),
            }
            let bytes = js_sys::Uint8Array::from(buffer.borrow().as_slice());
            hand_over(&entry, &bytes)
        };
        let describe =
            |meta: &rars_rs::ExtractedEntryMeta| -> rars_rs::Result<Option<(js_sys::Object, String, String)>> {
                let Some((stored, path)) = output_paths(meta, family, encoding, flatten, rules)? else {
                    return Ok(None);
                };
                let entry = js_sys::Object::new();
                set_error_field(&entry, "path", &path.as_str().into());
                set_error_field(&entry, "stored", &stored.as_str().into());
                set_error_field(&entry, "isDirectory", &meta.is_directory.into());
                if let Some(time) = meta.modified {
                    let seconds = time.unix_seconds() as f64 + f64::from(time.nanoseconds()) / 1e9;
                    set_error_field(&entry, "mtime", &seconds.into());
                }
                if let Some(mode) = rars_rs::output_modes::restored_mode(meta) {
                    set_error_field(&entry, "mode", &mode.into());
                    let early = !rars_rs::output_modes::waits_for_end(mode);
                    set_error_field(&entry, "modeEarly", &early.into());
                }
                Ok(Some((entry, stored, path)))
            };
        let result = progress::watching(progress, || {
            let count = progress::ReadCount::with_total("extracting", total);
            let open =
                |meta: &rars_rs::ExtractedEntryMeta| -> rars_rs::Result<Box<dyn std::io::Write>> {
                    flush()?;
                    // A member whose name leaves nothing to write it under is passed over.
                    let Some((entry, _, _)) = describe(meta)? else {
                        return Ok(Box::new(std::io::sink()));
                    };
                    let buffer = Rc::new(RefCell::new(Vec::new()));
                    *pending.borrow_mut() = Some((entry.into(), Rc::clone(&buffer)));
                    Ok(count.counted(Box::new(SharedBytes(buffer))))
                };
            let link = |meta: &rars_rs::ExtractedEntryMeta, link: ExtractedLink<'_>| {
                flush()?;
                let Some((entry, stored, path)) = describe(meta)? else {
                    return Ok(());
                };
                if symlinks == SymlinkPolicy::Skip && link.is_symlink() {
                    skipped_symlinks.borrow_mut().insert(stored);
                    return Ok(());
                }
                let target = rars_rs::output_links::link_target_in(
                    &tree,
                    std::path::Path::new(""),
                    std::path::Path::new(&path),
                    meta,
                    link,
                    family,
                    flatten,
                    rules,
                )?;
                let target = match target {
                    None if symlinks == SymlinkPolicy::All => {
                        rars_rs::output_links::stored_symlink_target(link, family, rules)
                    }
                    target => target,
                };
                let target = match (target, link) {
                    (Some(target), ExtractedLink::HardLink { .. })
                        if symlinks != SymlinkPolicy::All =>
                    {
                        // Linked to a symlink, it is that symlink in another directory.
                        let inside = match tree.read_created_link(&target)? {
                            Some(points_at) => {
                                rars_rs::output_links::hard_linked_symlink_stays_inside(
                                    &tree,
                                    std::path::Path::new(""),
                                    std::path::Path::new(&path),
                                    &points_at,
                                )?
                            }
                            None => true,
                        };
                        inside.then_some(target)
                    }
                    (target, _) => target,
                };
                // A kind this build doesn't know is skipped like an unsafe one.
                let kind = match link {
                    ExtractedLink::Symlink { directory, .. }
                    | ExtractedLink::WindowsSymlink { directory, .. } => {
                        Some(("symlink", directory))
                    }
                    ExtractedLink::Junction { .. } => Some(("junction", true)),
                    ExtractedLink::HardLink { .. } => Some(("hardlink", false)),
                    ExtractedLink::FileCopy { .. } => Some(("copy", false)),
                    _ => None,
                };
                let links_to_skipped = matches!(
                    link,
                    ExtractedLink::HardLink { .. } | ExtractedLink::FileCopy { .. }
                ) && target
                    .as_ref()
                    .is_some_and(|target| skipped_symlinks.borrow().contains(&slash_path(target)));
                if links_to_skipped {
                    return Err(rars_rs::Error::InvalidArgument(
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
                hand_over(&entry, &JsValue::UNDEFINED)
            };
            let result = if let Some(members) = &selected {
                with_later_volumes(archives, options, cut_goes_on, next_volume, |mut later| {
                    let mut link = link;
                    walk_selected_volumes(
                        VolumeSet::Arriving(rars_rs::extract_engine::Arriving {
                            first: &archives[0],
                            later: &mut *later,
                        }),
                        options,
                        members,
                        &mut |_, meta| open(meta),
                        &mut link,
                    )
                    .and_then(|()| flush())
                })
            } else if (options.salvage || self.is_whole_alone()) && next_volume.is_none() {
                // A salvaged set may end early: it is the volumes it was opened with, and
                // waits for no more. A volume on its own reads as a lone archive once its
                // split members are gone.
                Ok(if archives.len() == 1 {
                    archives[0].extract_with_links(options, open, link)
                } else {
                    let mut link = link;
                    walk_volumes(archives, options, &mut |_, meta| open(meta), &mut link)
                }
                .and_then(|()| flush()))
            } else {
                with_later_volumes(archives, options, cut_goes_on, next_volume, |mut later| {
                    let mut link = link;
                    walk_volumes(
                        rars_rs::extract_engine::Arriving {
                            first: &archives[0],
                            later: &mut *later,
                        },
                        options,
                        &mut |_, meta| open(meta),
                        &mut link,
                    )
                    .and_then(|()| flush())
                })
            };
            let result = if fed || selected.is_some() {
                result
            } else {
                let end = || self.check_end(volumes.as_deref(), options.salvage);
                result.map(|done| done.and_then(|()| end()))
            };
            if matches!(result, Ok(Ok(()))) {
                count.finish();
            } else if raised.borrow().is_none() {
                // A member that verified before the failure is still handed over;
                // the failure wins over one in doing so.
                let _ = flush();
                raised.take();
            }
            (result, progress::thrown())
        });
        let (result, thrown) = result;
        if let Some(error) = raised.into_inner().or(thrown) {
            return Err(error);
        }
        if let Some(report) = report {
            report.finish()?;
        }
        result?.map_err(js_error)
    }

    /// Volume `index` of the set, named as RAR names it and counted from this one, `first_name`;
    /// undefined when the name can't take one.
    #[wasm_bindgen(js_name = volumeName)]
    pub fn volume_name(&self, first_name: &str, index: usize) -> Option<String> {
        let (first, path) = (&self.archives[0], std::path::Path::new(first_name));
        match self.start {
            rars_rs::VolumeStart::Here => first.volume_path_from(path, index),
            _ => first.volume_path(path, index),
        }
        .map(|name| name.to_string_lossy().into_owned())
    }

    /// Whether the (first) archive opened is one volume of a set.
    #[wasm_bindgen(getter, js_name = isVolume)]
    pub fn is_volume(&self) -> bool {
        self.archives[0].is_volume()
    }

    /// The (first) archive's place in its set, counting the first as 0; undefined when
    /// its headers don't record it.
    #[wasm_bindgen(getter, js_name = volumeIndex)]
    pub fn volume_index(&self) -> Option<f64> {
        let index = self.archives[0].volume_index();
        let index = index.filter(|&index| index > 0 || !self.begins_inside_a_member());
        index.map(|index| index as f64)
    }

    /// Whether the (first) archive starts its set; undefined when its headers can't tell.
    #[wasm_bindgen(getter, js_name = isFirstVolume)]
    pub fn is_first_volume(&self) -> Option<bool> {
        if self.begins_inside_a_member() {
            return Some(false);
        }
        self.archives[0].is_first_volume()
    }

    /// Whether the (first) archive is a later volume of its set, by its headers or, where they
    /// don't say, its file name.
    #[wasm_bindgen(js_name = startsLate)]
    pub fn starts_late(&self, name: &str) -> bool {
        self.is_late(Some(std::path::Path::new(name)))
    }

    /// How the set names its volume files: "part" or "old".
    #[wasm_bindgen(getter, js_name = volumeNaming)]
    pub fn volume_naming(&self) -> String {
        match self.archives[0].volume_naming() {
            rars_rs::volume_name::VolumeNaming::Part => "part",
            rars_rs::volume_name::VolumeNaming::Old => "old",
        }
        .to_string()
    }

    /// Where the RAR data starts, which is past the stub in a self-extracting
    /// archive and zero otherwise.
    #[wasm_bindgen(getter, js_name = sfxOffset)]
    pub fn sfx_offset(&self) -> f64 {
        self.archives[0].sfx_offset() as f64
    }

    /// Which family of the format this archive belongs to: `rar13`,
    /// `rar15_40` or `rar50_plus`.
    #[wasm_bindgen(getter)]
    pub fn family(&self) -> String {
        self.archives[0].family().as_str().to_string()
    }
}

impl RarFile {
    /// The header that shows it is gone once the member is left out.
    fn begins_inside_a_member(&self) -> bool {
        let first = self.incomplete.first();
        first.is_some_and(|cut| cut.volume_index == 0 && cut.missing != "end")
    }

    fn is_late(&self, name: Option<&std::path::Path>) -> bool {
        self.begins_inside_a_member() || self.archives[0].starts_late(name)
    }

    /// Whether it is one volume read by itself, with no member that goes on into another.
    fn is_whole_alone(&self) -> bool {
        let volume = &self.archives[0];
        let last = volume.members().last();
        self.start == rars_rs::VolumeStart::OnlyThis
            && volume.is_volume()
            && last.is_none_or(|member| !member.meta.is_split_after)
    }

    /// The engine doesn't miss a volume that only a member left out goes on into, nor one after
    /// a set given whole. `pulled` are the volumes read for this call, if any were.
    fn check_end(
        &self,
        pulled: Option<&[rars_rs::ParsedFile]>,
        salvage: bool,
    ) -> rars_rs::Result<()> {
        if salvage || self.start == rars_rs::VolumeStart::OnlyThis {
            return Ok(());
        }
        let cut = self.incomplete.first();
        let cut_goes_on = pulled.is_none() && cut.is_some_and(|cut| cut.missing == "both");
        let volumes = pulled.unwrap_or(&self.archives);
        let last = volumes
            .last()
            .and_then(rars_rs::ParsedFile::has_next_volume);
        if cut_goes_on || last == Some(true) {
            return Err(rars_rs::Error::InVolume {
                index: volumes.len(),
                source: Box::new(rars_rs::Error::MissingVolume),
            });
        }
        Ok(())
    }

    /// The engine calls a member that began earlier damaged, when a volume is missing.
    fn refuse_cut_start(
        &self,
        salvage: bool,
        chosen: impl Fn(usize) -> bool,
    ) -> Result<(), JsValue> {
        if salvage {
            return Ok(());
        }
        let first = &self.archives[0];
        if first.is_solid() && self.is_late(None) {
            return Err(js_error(rars_rs::Error::SolidVolumesNotRead));
        }
        let cut = first.members().next();
        let cut = cut.filter(|member| member.meta.is_split_before);
        match cut {
            Some(cut) if chosen(0) => Err(js_error(
                rars_rs::Error::MissingVolume.at_entry(cut.meta.name, "decoding"),
            )),
            _ => Ok(()),
        }
    }

    /// Refuses a read of a member that a volume on its own holds only the start of:
    /// the rest is in the next volume, which wasn't given, so it is missing, as
    /// reading the set would report. Salvage has left such members out already.
    fn refuse_continued(&self, indices: &[usize]) -> Result<(), JsValue> {
        let [archive] = self.archives.as_slice() else {
            return Ok(());
        };
        let continued = archive.members().enumerate().any(|(index, member)| {
            member.meta.is_split_after && !member.meta.is_split_before && indices.contains(&index)
        });
        if continued {
            return Err(js_error(rars_rs::Error::InVolume {
                index: 1,
                source: Box::new(rars_rs::Error::MissingVolume),
            }));
        }
        Ok(())
    }

    fn resolve_call_encoding(
        &self,
        options: &mut rars_rs::ArchiveReadOptions<'_>,
        next_volume: &mut Option<js_sys::Function>,
    ) -> Result<Option<Vec<rars_rs::ParsedFile>>, JsValue> {
        match options.legacy_name_encoding {
            Some(LegacyNameEncoding::Detect) if next_volume.is_some() => {
                let volumes = with_later_volumes(
                    &self.archives,
                    *options,
                    self.cut_goes_on,
                    next_volume.take(),
                    |mut later| {
                        let mut volumes = vec![self.archives[0].clone()];
                        while volumes
                            .last()
                            .expect("the first volume is present")
                            .has_next_volume()
                            != Some(false)
                        {
                            let Some(volume) = later.next() else { break };
                            volumes.push(volume?);
                        }
                        Ok(volumes)
                    },
                )?
                .map_err(js_error)?;
                options.legacy_name_encoding =
                    rars_rs::detect_volume_legacy_name_encoding(&volumes);
                Ok(Some(volumes))
            }
            Some(LegacyNameEncoding::Detect) => {
                options.legacy_name_encoding = if self.detect_encoding {
                    self.encoding
                } else {
                    rars_rs::detect_volume_legacy_name_encoding(&self.archives)
                };
                Ok(None)
            }
            None => {
                options.legacy_name_encoding = self.encoding;
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    /// `test` once its options are settled.
    fn test_with(
        &self,
        archives: &[rars_rs::ParsedFile],
        options: rars_rs::ArchiveReadOptions<'_>,
        progress: Option<js_sys::Function>,
        next_volume: Option<js_sys::Function>,
    ) -> Result<(), JsValue> {
        // A volume on its own is the start of its set, so running out of it is a
        // missing volume, as extraction and Python have it. Salvage stops there.
        let lone_volume = !options.salvage
            && !self.is_whole_alone()
            && archives.len() == 1
            && archives[0].is_volume();
        if next_volume.is_some() || lone_volume {
            return progress::watching(progress, || {
                let count = progress::ReadCount::with_total("testing", None);
                let result =
                    with_later_volumes(archives, options, self.cut_goes_on, next_volume, |later| {
                        archives[0].extract_with_volumes(later, options, |_| {
                            Ok(count.counted(Box::new(std::io::sink())))
                        })
                    });
                if matches!(result, Ok(Ok(()))) {
                    count.finish();
                }
                result
            })?
            .map_err(js_error);
        }
        if progress.is_some() {
            return progress::watching(progress, || test_counted(archives, options))
                .map_err(js_error);
        }
        if archives.len() == 1 {
            return archives[0].test_with_options(options).map_err(js_error);
        }
        rars_rs::extract_volumes_to_with_options(archives, options, |_| {
            Ok(Box::new(std::io::sink()) as Box<dyn std::io::Write>)
        })
        .map_err(js_error)
    }

    /// Reads `indices` with each member that fails reported to `member_error`, as
    /// Python's `on_member_error`. A reported member gets what was delivered for it
    /// under salvage, and nothing otherwise: what a decoder wrote before it found
    /// the failure isn't the member's own.
    fn read_reporting(
        &self,
        indices: &[usize],
        password: Option<Password>,
        settings: &JsValue,
        progress: Option<js_sys::Function>,
        member_error: Option<js_sys::Function>,
    ) -> Result<Vec<Option<Vec<u8>>>, JsValue> {
        // A set's reads count the outputs opened, which a member failing before its
        // output would upset.
        let later = |index: usize| match self.places.get(index) {
            Some(&(0, at)) => self.archives[0]
                .members()
                .nth(at)
                .is_none_or(|member| member.meta.is_split_after),
            _ => true,
        };
        if self.archives.len() > 1 && indices.iter().any(|&index| later(index)) {
            return Err(binding_error(
                "INVALID_OPTION",
                "onMemberError can't be combined with reading a member in a later volume; test() and extractAll() can carry on past those",
            ));
        }
        let password = password_bytes(password)?.or_else(|| self.password.clone());
        let mut options = read_options(password.as_deref(), settings)?;
        self.resolve_call_encoding(&mut options, &mut None)?;
        let report =
            member_errors::Reporting::start(member_error, options.legacy_name_encoding, false);
        let options = report
            .as_ref()
            .map_or(options, |report| report.handling(options));
        let data = if progress.is_some() && self.archives.len() == 1 {
            progress::watching(progress, || {
                read_counted(&self.archives[0], indices, options)
            })
        } else if self.archives.len() == 1 {
            self.archives[0].read_members_at_with_options(indices, options)
        } else {
            rars_rs::read_volume_members_at_with_options(&self.archives, indices, options)
        };
        if let Some(report) = report {
            report.finish()?;
        }
        data.map_err(js_error)
    }
}

/// Tests the archive or set a member at a time, counting each as it is verified.
fn test_counted(
    archives: &[rars_rs::ParsedFile],
    options: rars_rs::ArchiveReadOptions<'_>,
) -> rars_rs::Result<()> {
    // The callback names directories and every member with a payload in archive
    // order, a member at a time; each counts as it is verified.
    let members: Vec<rars_rs::ArchiveMember> = if archives.len() == 1 {
        archives[0].members().collect()
    } else {
        rars_rs::volume_members(archives)?
    };
    let mut sizes = members
        .iter()
        .filter(|member| member.meta.is_directory || member.meta.has_payload())
        .map(|member| (!member.meta.is_directory).then_some(member.meta.unpacked_size))
        .collect::<Vec<_>>()
        .into_iter();
    let total = members
        .iter()
        .filter(|member| member.meta.has_payload())
        .map(|member| member.meta.unpacked_size)
        .sum();
    let count = progress::ReadCount::new("testing", total);
    let mut previous = 0;
    let mut tested = |_: &rars_rs::ExtractedEntryMeta| {
        count.add(std::mem::take(&mut previous));
        previous = sizes.next().flatten().unwrap_or(0);
        Ok(())
    };
    if archives.len() == 1 {
        archives[0].test_with_options_and_callback(options, &mut tested)?;
    } else {
        rars_rs::test_volumes_with_options_and_callback(archives, options, &mut tested)?;
    }
    count.finish();
    Ok(())
}

/// Collects one member's bytes for `extractEach`.
struct SharedBytes(std::rc::Rc<std::cell::RefCell<Vec<u8>>>);

impl std::io::Write for SharedBytes {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

thread_local! {
    /// The caller's next-volume function for the call in progress, and what it threw.
    /// It is kept here, not in the volume iterator, because the core reads later volumes
    /// through an iterator that must be `Send`, which a JavaScript function isn't; bare
    /// WebAssembly has one thread, so the call that set it is the one that reads it.
    static NEXT_VOLUME: std::cell::RefCell<Option<js_sys::Function>> =
        const { std::cell::RefCell::new(None) };
    static VOLUME_RAISED: std::cell::RefCell<Option<JsValue>> =
        const { std::cell::RefCell::new(None) };
}

/// A set's later volumes, pulled from the caller's function as the core reaches them.
struct Arriving<'a> {
    session: rars_rs::read_session::ReadSession<'a>,
    /// Whether the next volume starts with more of the member that was left out.
    cut_goes_on: bool,
}

impl Iterator for Arriving<'_> {
    type Item = rars_rs::Result<rars_rs::ParsedFile>;

    fn next(&mut self) -> Option<Self::Item> {
        let answer = NEXT_VOLUME.with(|slot| {
            slot.borrow()
                .as_ref()
                .map(|next| next.call0(&JsValue::NULL))
        })?;
        match answer {
            Ok(volume) if volume.is_undefined() || volume.is_null() => {
                let missing = std::mem::take(&mut self.cut_goes_on);
                missing.then_some(Err(rars_rs::Error::MissingVolume))
            }
            Ok(volume) => match volume.dyn_into::<js_sys::Uint8Array>() {
                Ok(bytes) => Some(self.session.read_owned(bytes.to_vec()).map(|mut volume| {
                    self.cut_goes_on =
                        self.cut_goes_on && rars_rs::drop_leading_fragment(&mut volume);
                    volume
                })),
                Err(_) => Some(Err(rars_rs::Error::InvalidArgument(
                    "a volume must be a Uint8Array",
                ))),
            },
            Err(error) => {
                VOLUME_RAISED.with(|slot| *slot.borrow_mut() = Some(error));
                Some(Err(rars_rs::Error::InvalidArgument(
                    "volumes raised an exception",
                )))
            }
        }
    }
}

/// Runs `run` with the set's later volumes: those opened with `archives`, or, given
/// `next`, each pulled from it as needed until it returns undefined. What `next` threw
/// is raised in place of the error it caused.
fn with_later_volumes<T>(
    archives: &[rars_rs::ParsedFile],
    options: rars_rs::ArchiveReadOptions<'_>,
    cut_goes_on: bool,
    next: Option<js_sys::Function>,
    run: impl FnOnce(
        Box<dyn Iterator<Item = rars_rs::Result<rars_rs::ParsedFile>> + Send + '_>,
    ) -> rars_rs::Result<T>,
) -> Result<rars_rs::Result<T>, JsValue> {
    let Some(next) = next else {
        return Ok(run(Box::new(archives[1..].iter().cloned().map(Ok))));
    };
    let session = rars_rs::read_session::ReadSession::continuing(&archives[0], options);
    NEXT_VOLUME.with(|slot| *slot.borrow_mut() = Some(next));
    let result = run(Box::new(Arriving {
        session,
        cut_goes_on,
    }));
    NEXT_VOLUME.with(|slot| *slot.borrow_mut() = None);
    match VOLUME_RAISED.with(|slot| slot.borrow_mut().take()) {
        Some(error) => Err(error),
        None => Ok(result),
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

/// The output directory as the Node worker sees it, for the link containment check.
struct JsTree(js_sys::Function);

impl JsTree {
    fn ask(
        &self,
        path: &std::path::Path,
        stored: bool,
    ) -> std::io::Result<Option<std::path::PathBuf>> {
        let answer = self
            .0
            .call2(&JsValue::NULL, &slash_path(path).into(), &stored.into())
            .map_err(|_| std::io::Error::other("reading a link in the output directory failed"))?;
        Ok(answer.as_string().map(std::path::PathBuf::from))
    }

    /// The target of the symlink made for the member stored as `stored`, wherever it was put.
    fn read_created_link(
        &self,
        stored: &std::path::Path,
    ) -> std::io::Result<Option<std::path::PathBuf>> {
        self.ask(stored, true)
    }
}

impl rars_rs::output_links::OutputTree for JsTree {
    fn read_link(&self, path: &std::path::Path) -> std::io::Result<Option<std::path::PathBuf>> {
        self.ask(path, false)
    }
}

/// A relative path as `/`-separated text, the form the worker joins onto its directory.
/// An absolute path, as an `all` link's target may be, keeps its one leading `/`.
fn slash_path(path: &std::path::Path) -> String {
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

/// The member's stored and output paths, `/`-separated, as the library's extraction maps
/// them under `rules`. They differ only when flattening. `None` when nothing is
/// left of the name.
fn output_paths(
    meta: &rars_rs::ExtractedEntryMeta,
    family: rars_rs::ArchiveFamily,
    encoding: Option<rars_rs::filename::LegacyNameEncoding>,
    flatten: bool,
    rules: rars_rs::filename::NameRules,
) -> rars_rs::Result<Option<(String, String)>> {
    let Some((_, stored)) =
        rars_rs::extract_engine::member_output_path(meta, family, encoding, rules)?
    else {
        return Ok(None);
    };
    let relative = if flatten {
        rars_rs::output_staging::flat_relative(&stored)
    } else {
        stored.clone()
    };
    Ok(Some((slash_path(&stored), slash_path(&relative))))
}

/// Selected members decoded in one pass, counted as they decode. Unselected solid
/// predecessors decode into a sink and aren't counted.
fn read_counted(
    archive: &rars_rs::ParsedFile,
    indices: &[usize],
    options: rars_rs::ArchiveReadOptions<'_>,
) -> rars_rs::Result<Vec<Option<Vec<u8>>>> {
    let selected: std::collections::HashSet<usize> = indices.iter().copied().collect();
    let total = archive
        .members()
        .enumerate()
        .filter(|(index, member)| selected.contains(index) && member.meta.has_payload())
        .map(|(_, member)| member.meta.unpacked_size)
        .sum();
    let count = progress::ReadCount::new("reading", total);
    let data =
        archive.read_members_at_wrapped(indices, options, |_, writer| count.counted(writer))?;
    count.finish();
    Ok(data)
}

fn info_with_encoding(
    member: rars_rs::ArchiveMember,
    encoding: Option<rars_rs::filename::LegacyNameEncoding>,
) -> rars_rs::Result<RarInfo> {
    let display_name = String::from_utf8_lossy(&member.decoded_name(encoding)?).into_owned();
    let mut info = info_from_member(member);
    info.display_name = display_name;
    Ok(info)
}

fn info_from_member(member: rars_rs::ArchiveMember) -> RarInfo {
    let solid = member.is_solid();
    let crc = member.crc32();
    // A malformed extended time record still leaves the main header's time.
    let times = member.times().unwrap_or_else(|_| rars_rs::FileTimes {
        modified: member.meta.modification_time(),
        ..Default::default()
    });
    let link = member.meta.is_redirection || member.is_legacy_unix_symlink();
    let seconds = |time: Option<rars_rs::Timestamp>| {
        time.map(|time| time.unix_seconds() as f64 + f64::from(time.nanoseconds()) / 1e9)
    };
    RarInfo {
        mtime: seconds(times.modified),
        atime: seconds(times.accessed),
        birthtime: seconds(times.created),
        display_name: String::from_utf8_lossy(&member.meta.name).into_owned(),
        name: member.meta.name,
        size: member.meta.unpacked_size as f64,
        packed_size: member.meta.packed_size as f64,
        crc,
        host_os: member.meta.host_os.map(|os| os as f64),
        file_attr: member.meta.file_attr as f64,
        encrypted: member.meta.is_encrypted,
        stored: member.meta.is_stored,
        solid,
        directory: member.meta.is_directory,
        split_before: member.meta.is_split_before,
        split_after: member.meta.is_split_after,
        volume_index: 0,
        link,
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
        let password = password_bytes(password)?.or_else(|| archive.password.clone());
        let mut options = read_options(password.as_deref(), &settings)?;
        if archive.start == rars_rs::VolumeStart::OnlyThis && archive.is_volume() {
            return Err(binding_error(
                "INVALID_OPTION",
                "an archive opened with start: \"only_this\" can't rewrite its volume set; open it without that",
            ));
        }
        archive.refuse_cut_start(options.salvage, |_| true)?;
        archive.check_end(None, options.salvage).map_err(js_error)?;
        archive.resolve_call_encoding(&mut options, &mut None)?;
        let (first, later) = archive
            .archives
            .split_first()
            .expect("a file has a first volume");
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
                archives: archive.archives.clone(),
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
        let options = read_options(rewrite.password.as_deref(), &rewrite.settings)?;
        let mut builder = self.inner.clone();
        let raised = std::cell::RefCell::new(None);
        let (first, later) = rewrite
            .archives
            .split_first()
            .expect("a set has a first volume");
        let staged = first.with_rewrite_payloads(
            later,
            &payloads,
            options,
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
    repair_core(&data, password.as_deref())
        .map(|result| result.data)
        .map_err(js_error)
}

fn repair_core(
    data: &[u8],
    password: Option<&[u8]>,
) -> rars_rs::Result<rars_rs::RecoveryRepairResult> {
    rars_rs::ArchiveReader::repair_with_options(
        data,
        rars_rs::ArchiveReadOptions::with_optional_password(password),
    )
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
    let result = repair_core(&data, password.as_deref()).map_err(js_error)?;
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
fn volume_start(settings: &JsValue) -> Result<rars_rs::VolumeStart, JsValue> {
    let start = opt_value(settings, "start")?;
    if start.is_null() || start.is_undefined() {
        return Ok(rars_rs::VolumeStart::Set);
    }
    match start.as_string().as_deref() {
        Some("set") => Ok(rars_rs::VolumeStart::Set),
        Some("here") => Ok(rars_rs::VolumeStart::Here),
        Some("only_this") => Ok(rars_rs::VolumeStart::OnlyThis),
        _ => Err(binding_error(
            "INVALID_OPTION",
            "start must be \"set\", \"here\" or \"only_this\"",
        )),
    }
}

fn read_options<'a>(
    password: Option<&'a [u8]>,
    settings: &JsValue,
) -> Result<rars_rs::ArchiveReadOptions<'a>, JsValue> {
    let mut options = rars_rs::ArchiveReadOptions::with_optional_password(password);
    let encoding = opt_value(settings, "legacyNameEncoding")?;
    if !encoding.is_null() && !encoding.is_undefined() {
        options.legacy_name_encoding = Some(
            encoding
                .as_string()
                .ok_or_else(|| {
                    binding_error("INVALID_OPTION", "legacyNameEncoding must be a string")
                })?
                .parse()
                .map_err(js_error)?,
        );
    }
    options.max_header_count = read_limit(settings, "maxHeaderCount")?;
    options.max_header_bytes = read_limit(settings, "maxHeaderBytes")?;
    options.max_member_output_bytes = read_limit(settings, "maxMemberOutputBytes")?;
    options.max_total_output_bytes = read_limit(settings, "maxTotalOutputBytes")?;
    options.max_reader_workspace_bytes = read_limit(settings, "maxReaderWorkspaceBytes")?;
    options.rar50_dictionary_size_limit = read_limit(settings, "maxRar50DictionaryBytes")?;
    options.rar50_buffered_decode_limit = read_limit(settings, "maxRar50BufferedMemberBytes")?;
    options.allow_rar3_vm_programs = opt_bool(settings, "allowRar3VmPrograms")?;
    options.salvage = opt_bool(settings, "salvage")?;
    Ok(options)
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
        let archive = rars_rs::ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
        let infos: Vec<_> = archive.members().map(super::info_from_member).collect();
        let file = super::RarFile {
            places: (0..infos.len()).map(|index| (0, index)).collect(),
            infos,
            encoding: None,
            detect_encoding: false,
            archives: vec![archive],
            password: None,
            incomplete: Vec::new(),
            start: rars_rs::VolumeStart::Set,
            cut_goes_on: false,
        };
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
            let archive = rars_rs::ArchiveReader::read_owned(builder.to_bytes().unwrap()).unwrap();
            let flags: Vec<_> = archive
                .members()
                .map(|member| super::info_from_member(member).solid)
                .collect();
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
