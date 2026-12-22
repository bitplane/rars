import sys
import time
from datetime import datetime, timedelta, timezone

import pytest
import rars


@pytest.mark.parametrize("seconds, expected", [
    (None, None),
    (0, (1970, 1, 1, 0, 0, 0)),
    (951_827_696, (2000, 2, 29, 12, 34, 56)),
    (1_700_000_002, (2023, 11, 14, 22, 13, 22)),
    (0xFFFFFFFF, (2106, 2, 7, 6, 28, 15)),
])
def test_rar5_times_are_unix_and_date_time_is_local(seconds, expected):
    builder = rars.RarBuilder(level=0)
    builder.add_bytes(b"time", "file", mtime=seconds)
    info = rars.RarFile(builder.to_bytes()).getinfo("file")
    if seconds is None:
        assert info.date_time is info.mtime is info.mtime_ns is None
        return
    assert info.mtime_ns == seconds * 10**9
    assert info.mtime == seconds
    assert info.date_time == time.localtime(seconds)[:6]
    assert time.gmtime(seconds)[:6] == expected


@pytest.mark.parametrize("mtime_ns", [-315_521_755_000_000_100, 7_258_215_845_123_456_700])
def test_rar5_times_past_32_bits_have_a_date_time(mtime_ns):
    builder = rars.RarBuilder(level=0)
    builder.add_bytes(b"time", "file")
    builder.set_times("file", mtime_ns=mtime_ns)
    info = rars.RarFile(builder.to_bytes()).getinfo("file")
    assert info.mtime_ns == mtime_ns
    local = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=mtime_ns // 10**9)
    # Windows' own conversions stop short of these dates.
    if sys.platform != "win32":
        local = local.astimezone()
        assert info.date_time == local.timetuple()[:6]
    assert info.date_time[0] == local.year


def test_legacy_date_time_keeps_stored_wall_clock_fields():
    # RAR 1.3-4.x store local wall-clock fields; date_time shows them as stored.
    seconds = int(datetime(2026, 7, 15, 15, 23, 42).timestamp())
    builder = rars.RarBuilder(version="rar29", level=0)
    builder.add_bytes(b"time", "file", mtime=seconds)
    archive = rars.RarFile(builder.to_bytes())
    assert archive.getinfo("file").date_time == (2026, 7, 15, 15, 23, 42)


@pytest.mark.parametrize("format", ["rar29", "rar50"])
def test_mtime_takes_a_float_as_stat_gives_it(format):
    builder = rars.RarBuilder(version=format, level=0)
    builder.add_bytes(b"time", "file", mtime=1_700_000_000.25)
    info = rars.RarFile(builder.to_bytes()).getinfo("file")
    if format == "rar50":
        assert info.mtime_ns == 1_700_000_000_250_000_000
    else:
        assert info.mtime == pytest.approx(1_700_000_000.25, abs=2)
    with pytest.raises(ValueError):
        builder.add_bytes(b"x", "nan", mtime=float("nan"))


@pytest.mark.parametrize("mtime, mtime_ns", [
    # In range, every nanosecond the float gives is kept.
    (1_700_000_000.1234567, 1_700_000_000_123_456_717),
    (4_294_967_295.3, 4_294_967_295_300_000_191),
    # Outside 1970 to 2106 they are rounded to the 100 ns RAR 5 stores.
    (4_294_967_296.3, 4_294_967_296_300_000_200),
    (7_258_215_845.123457, 7_258_215_845_123_457_000),
    (-1.1, -1_100_000_000),
    (-10_000_000_000.1, -10_000_000_000_100_000_400),
])
def test_a_float_mtime_is_stored_to_what_rar5_keeps(mtime, mtime_ns):
    builder = rars.RarBuilder(level=0)
    builder.add_bytes(b"time", "file", mtime=mtime)
    assert rars.RarFile(builder.to_bytes()).getinfo("file").mtime_ns == mtime_ns
