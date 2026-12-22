//! Timestamp conversions shared by archive consumers.
//! Legacy DOS values follow the established extracting-machine local-zone policy.

use crate::local_zone::LocalZone;
use crate::{ArchiveFamily, TimeRefinement};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A stored timestamp with its interpretation attached, before refinements.
///
/// This is a view of archive metadata, not necessarily a valid instant.
/// Presence is represented separately by `Option<StoredTimestamp>`:
/// `DosLocal(0)` is an invalid stored date, while `UnixSeconds(0)` is the Unix
/// epoch. Odd-second and subsecond refinements remain separate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoredTimestamp {
    /// Packed DOS date/time fields with no stored timezone and two-second
    /// resolution. Obtaining an instant requires a timezone policy.
    DosLocal(u32),
    /// Absolute whole seconds since the Unix epoch.
    UnixSeconds(u32),
    /// Absolute Windows FILETIME, in 100-nanosecond ticks since 1601: how a
    /// RAR5 time outside the range of [`Self::UnixSeconds`] is given.
    Filetime(u64),
}

impl StoredTimestamp {
    pub(crate) fn from_family(family: ArchiveFamily, raw: u32) -> Self {
        match family {
            ArchiveFamily::Rar13 | ArchiveFamily::Rar15To40 => Self::DosLocal(raw),
            ArchiveFamily::Rar50Plus => Self::UnixSeconds(raw),
        }
    }

    /// Calendar fields `(year, month, day, hour, minute, second)` for display.
    ///
    /// DOS values expose the stored wall-clock fields without timezone
    /// conversion; absolute values use UTC. Refinements are not applied. For
    /// compatibility with Python date tuples, a zero DOS month or day returns
    /// `None`; other field values are exposed without validation.
    /// Use [`crate::ArchiveMemberMeta::modification_time`] to obtain an instant
    /// under the existing local-zone and refinement policy instead.
    pub fn calendar_fields(self) -> Option<(u16, u8, u8, u8, u8, u8)> {
        match self {
            Self::UnixSeconds(seconds) => Some(unix_datetime(seconds)),
            Self::Filetime(ticks) => calendar(filetime_unix_seconds(ticks)),
            Self::DosLocal(raw) => {
                let year = 1980 + ((raw >> 25) & 0x7f) as u16;
                let month = ((raw >> 21) & 0x0f) as u8;
                let day = ((raw >> 16) & 0x1f) as u8;
                let hour = ((raw >> 11) & 0x1f) as u8;
                let minute = ((raw >> 5) & 0x3f) as u8;
                let second = ((raw & 0x1f) * 2) as u8;
                (month != 0 && day != 0).then_some((year, month, day, hour, minute, second))
            }
        }
    }

    /// Calendar fields as [`Self::calendar_fields`] gives them, but in the
    /// local time zone: an absolute time is shifted by the zone's offset at
    /// that instant, and DOS fields, already local, are left as they are.
    pub fn local_calendar_fields(self) -> Option<(u16, u8, u8, u8, u8, u8)> {
        let instant = match self {
            Self::UnixSeconds(seconds) => i64::from(seconds),
            Self::Filetime(ticks) => filetime_unix_seconds(ticks),
            Self::DosLocal(_) => return self.calendar_fields(),
        };
        crate::Timestamp::from_unix_seconds(instant).local_calendar_fields()
    }
}

impl crate::Timestamp {
    /// Calendar fields `(year, month, day, hour, minute, second)` for display,
    /// in the local time zone. `None` outside years 0 to 65535.
    pub fn local_calendar_fields(self) -> Option<(u16, u8, u8, u8, u8, u8)> {
        let instant = self.unix_seconds();
        calendar(instant.checked_add(i64::from(LocalZone::current().offset_at(instant)))?)
    }
}

/// Whole Unix seconds, rounded down, of a FILETIME.
fn filetime_unix_seconds(ticks: u64) -> i64 {
    (ticks / FILETIME_TICKS_PER_SECOND) as i64 - FILETIME_UNIX_EPOCH_SECONDS as i64
}

pub(crate) const FILETIME_UNIX_EPOCH_SECONDS: u64 = 11_644_473_600;
pub(crate) const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;

pub fn current_filetime() -> u64 {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let seconds = duration
        .as_secs()
        .saturating_add(FILETIME_UNIX_EPOCH_SECONDS)
        .saturating_mul(FILETIME_TICKS_PER_SECOND);
    seconds.saturating_add(u64::from(duration.subsec_nanos() / 100))
}

pub fn format_filetime_utc(filetime: u64) -> String {
    try_format_filetime_utc(filetime).unwrap_or_else(|| format!("{filetime:#018x}"))
}

/// UTC calendar fields for a RAR5 whole-second timestamp, including Unix epoch.
pub fn unix_datetime(seconds: u32) -> (u16, u8, u8, u8, u8, u8) {
    calendar(i64::from(seconds)).expect("32-bit Unix seconds end in 2106")
}

/// The calendar fields of `seconds` since 1970, in whichever zone they count.
/// `None` for a year that doesn't fit its field.
fn calendar(seconds: i64) -> Option<(u16, u8, u8, u8, u8, u8)> {
    // An `i32` of days keeps the year within `civil_from_days`.
    let days = i32::try_from(seconds.div_euclid(86_400)).ok()?;
    let (year, month, day) = civil_from_days(i64::from(days));
    let within_day = seconds.rem_euclid(86_400);
    Some((
        u16::try_from(year).ok()?,
        month as u8,
        day as u8,
        (within_day / 3600) as u8,
        ((within_day % 3600) / 60) as u8,
        (within_day % 60) as u8,
    ))
}

/// Supplies the local time zone on bare WebAssembly, which has no other way to
/// know it: `offset_at` gives the offset in force at a Unix time, in seconds
/// east of UTC. Without this call the zone is UTC there. The first call counts.
#[doc(hidden)]
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub fn set_local_offset_source(offset_at: fn(i64) -> i32) {
    crate::local_zone::set_host_offset(offset_at);
}

/// `time` as the DOS timestamp RAR 1.3–4.x store: local wall-clock fields
/// in 2-second steps, so an odd second and any fraction round down. `None`
/// outside 1980–2107. For callers of the per-format writers, which take
/// each format's stored form.
pub fn dos_time(time: crate::Timestamp) -> Option<u32> {
    let seconds = u64::try_from(time.unix_seconds()).ok()?;
    system_time_to_dos_time(UNIX_EPOCH + Duration::from_secs(seconds))
}

/// A stored modification time in Unix time, for every family: DOS values go
/// through the local zone, and `None` stands for an absent or invalid one.
pub(crate) fn stored_to_unix(
    family: ArchiveFamily,
    file_time: Option<u32>,
    refinement: Option<TimeRefinement>,
) -> Option<crate::Timestamp> {
    let raw = file_time?;
    if family == ArchiveFamily::Rar50Plus {
        let nanoseconds = refinement.map_or(0, |detail| detail.nanoseconds);
        return crate::Timestamp::new(i64::from(raw), nanoseconds);
    }
    extracted_system_time(family, Some(raw), refinement)
        .and_then(|time| crate::Timestamp::try_from(time).ok())
}

/// A FILETIME in Unix time.
pub(crate) fn filetime_to_unix(ticks: u64) -> Option<crate::Timestamp> {
    crate::file_times::RecordTime::WindowsFiletime(ticks).timestamp()
}

/// Converts a present stored timestamp without treating Unix epoch as missing.
/// Legacy DOS zero remains invalid under the existing local-zone conversion.
pub(crate) fn extracted_system_time(
    family: ArchiveFamily,
    file_time: Option<u32>,
    refinement: Option<TimeRefinement>,
) -> Option<SystemTime> {
    let file_time = file_time?;
    let base = match family {
        ArchiveFamily::Rar13 | ArchiveFamily::Rar15To40 => dos_time_to_system_time(file_time),
        ArchiveFamily::Rar50Plus => Some(UNIX_EPOCH + Duration::from_secs(u64::from(file_time))),
    }?;
    // A DOS timestamp counts in two-second steps, so an odd second and any
    // sub-second detail arrive separately and have to be added back on.
    let Some(refinement) = refinement else {
        return Some(base);
    };
    let extra = Duration::from_secs(u64::from(refinement.add_second))
        + Duration::from_nanos(u64::from(refinement.nanoseconds));
    base.checked_add(extra).or(Some(base))
}

/// A DOS timestamp is a wall-clock reading with no zone, so both directions go
/// through the local zone rather than UTC. See [`crate::tzif`] for why, and for
/// what that costs.
fn system_time_to_dos_time(time: SystemTime) -> Option<u32> {
    let instant = i64::try_from(time.duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()?;
    let local = instant.checked_add(i64::from(LocalZone::current().offset_at(instant)))?;
    let seconds = u64::try_from(local).ok()?;
    let days = i64::try_from(seconds / 86_400).ok()?;
    let seconds_of_day = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    if !(1980..=2107).contains(&year) {
        return None;
    }
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;
    Some(
        ((u32::try_from(year - 1980).ok()?) << 25)
            | (month << 21)
            | (day << 16)
            | ((hour as u32) << 11)
            | ((minute as u32) << 5)
            | ((second as u32) / 2),
    )
}

fn dos_time_to_system_time(time: u32) -> Option<SystemTime> {
    if time == 0 {
        return None;
    }
    let second = (time & 0x1f) * 2;
    let minute = (time >> 5) & 0x3f;
    let hour = (time >> 11) & 0x1f;
    let day = (time >> 16) & 0x1f;
    let month = (time >> 21) & 0x0f;
    let year = 1980 + i32::try_from((time >> 25) & 0x7f).ok()?;
    // The five-bit day field cannot exceed 31.
    if month == 0 || month > 12 || day == 0 || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let local = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))?;
    let zone = LocalZone::current();
    let instant = local.checked_sub(i64::from(zone.offset_for_local(local)))?;
    Some(UNIX_EPOCH + Duration::from_secs(u64::try_from(instant).ok()?))
}

/// Avoids `SystemTime`: Windows cannot represent the far end of FILETIME.
fn try_format_filetime_utc(filetime: u64) -> Option<String> {
    let unix_seconds =
        (filetime / FILETIME_TICKS_PER_SECOND).checked_sub(FILETIME_UNIX_EPOCH_SECONDS)?;
    let days = i64::try_from(unix_seconds / 86_400).ok()?;
    let seconds_of_day = unix_seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

fn civil_from_days(days_since_unix_epoch: i64) -> (i32, u32, u32) {
    let z = days_since_unix_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(month <= 2);
    (year as i32, month as u32, day as u32)
}

fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    // The sole production caller extracts DOS years in 1980..=2107.
    let year = i64::from(year) - i64::from(month <= 2);
    let era = year / 400;
    let yoe = year - era * 400;
    let month = i64::from(month);
    let day = i64::from(day);
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::StoredTimestamp;

    #[test]
    fn calendar_conversions_match_every_day_in_the_dos_range() {
        // Independent Gregorian reference: count days from the Unix epoch,
        // using month lengths rather than the production March-based formula.
        let mut days = 0;
        for year in 1970..=2107 {
            let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            let months = [
                31,
                if leap { 29 } else { 28 },
                31,
                30,
                31,
                30,
                31,
                31,
                30,
                31,
                30,
                31,
            ];
            for (index, length) in months.into_iter().enumerate() {
                let month = index as u32 + 1;
                for day in 1..=length {
                    assert_eq!(super::civil_from_days(days), (year, month, day));
                    if year >= 1980 {
                        assert_eq!(super::days_from_civil(year, month, day), days);
                    }
                    days += 1;
                }
            }
        }
        assert_eq!(super::unix_datetime(u32::MAX), (2106, 2, 7, 6, 28, 15));
    }

    #[test]
    fn source_dos_conversion_refuses_dates_outside_its_year_range() {
        use std::time::{Duration, UNIX_EPOCH};
        assert!(super::system_time_to_dos_time(UNIX_EPOCH - Duration::from_secs(1)).is_none());
        // These dates remain outside the DOS range in every real timezone.
        for seconds in [0, 4_386_528_000] {
            // 1970-01-01 and 2109-01-02 UTC
            assert!(
                super::system_time_to_dos_time(UNIX_EPOCH + Duration::from_secs(seconds)).is_none()
            );
        }
        // Midyear is safely separated from a timezone-dependent year boundary.
        for (seconds, year) in [(331_344_000, 1980), (4_339_852_800, 2107)] {
            let packed =
                super::system_time_to_dos_time(UNIX_EPOCH + Duration::from_secs(seconds)).unwrap();
            assert_eq!(1980 + (packed >> 25), year);
            let decoded = super::dos_time_to_system_time(packed).unwrap();
            let original = UNIX_EPOCH + Duration::from_secs(seconds);
            assert!(original.duration_since(decoded).unwrap() < Duration::from_secs(2));
        }
    }

    #[test]
    fn filetime_format_boundaries_keep_epoch_and_far_future_dates() {
        let epoch = 116_444_736_000_000_000;
        assert_eq!(super::format_filetime_utc(epoch - 1), "0x019db1ded53e7fff");
        assert_eq!(super::format_filetime_utc(epoch), "1970-01-01T00:00:00Z");
        assert_eq!(
            super::format_filetime_utc(u64::MAX),
            "60056-05-28T05:36:10Z"
        );
    }

    #[test]
    fn filetime_calendar_fields_reach_its_whole_range() {
        let ticks = |unix: i64| (unix + 11_644_473_600) as u64 * 10_000_000;
        for (stored, expected) in [
            (0, (1601, 1, 1, 0, 0, 0)),
            (ticks(-315_521_755), (1960, 1, 2, 3, 4, 5)),
            (ticks(0) - 1, (1969, 12, 31, 23, 59, 59)),
            (ticks(7_258_215_845), (2200, 1, 2, 3, 4, 5)),
            (u64::MAX, (60056, 5, 28, 5, 36, 10)),
        ] {
            assert_eq!(
                StoredTimestamp::Filetime(stored).calendar_fields(),
                Some(expected)
            );
        }
        for seconds in [i64::MIN, -62_167_305_600, 1_i64 << 41, i64::MAX] {
            assert_eq!(
                crate::Timestamp::from_unix_seconds(seconds).local_calendar_fields(),
                None
            );
        }
    }

    #[test]
    fn invalid_dos_fields_do_not_become_extracted_instants() {
        // Packed DOS fields have independent ranges, with two-second units.
        let year = 40u32 << 25;
        let valid_date = year | (1 << 21) | (1 << 16);
        for raw in [
            year | (1 << 16), // month zero
            year | (13 << 21) | (1 << 16),
            year | (1 << 21), // day zero
            valid_date | (24 << 11),
            valid_date | (60 << 5),
            valid_date | 30, // second 60
        ] {
            for family in [crate::ArchiveFamily::Rar13, crate::ArchiveFamily::Rar15To40] {
                assert!(super::extracted_system_time(family, Some(raw), None).is_none());
            }
        }
    }

    #[test]
    fn stored_calendar_fields_keep_wall_clock_separate_from_utc() {
        assert_eq!(StoredTimestamp::DosLocal(0).calendar_fields(), None);
        assert_eq!(
            StoredTimestamp::UnixSeconds(0).calendar_fields(),
            Some((1970, 1, 1, 0, 0, 0))
        );
        assert_eq!(
            StoredTimestamp::DosLocal(0x5022_1882).calendar_fields(),
            Some((2020, 1, 2, 3, 4, 4))
        );
        assert_eq!(
            StoredTimestamp::UnixSeconds(1_582_934_400).calendar_fields(),
            Some((2020, 2, 29, 0, 0, 0))
        );
        // The display accessor retains historically exposed raw DOS fields,
        // rather than silently normalizing malformed dates into another date.
        assert_eq!(
            StoredTimestamp::DosLocal(u32::MAX).calendar_fields(),
            Some((2107, 15, 31, 31, 63, 62))
        );
    }
}
