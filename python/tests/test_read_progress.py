import random
import zlib

import pytest
import rars
from test_extract_guards import _headers, _read_vint


PAYLOAD = random.Random(5).randbytes(300_000)


def single_archive():
    builder = rars.RarBuilder(version="rar50", level=3)
    builder.add_bytes(PAYLOAD, "large.bin")
    builder.add_bytes(b"small", "small.txt")
    builder.add_directory("empty")
    return rars.RarFile(builder.to_bytes())


def test_extractall_reports_bytes_written_against_a_known_total(tmp_path):
    events = []
    single_archive().extractall(tmp_path, progress=events.append)

    assert events
    assert {event.phase for event in events} == {"extracting"}
    assert events[-1].completed == events[-1].total == len(PAYLOAD) + 5
    assert events[-1].percentage == 100.0
    assert events[-1].volume_index is None
    assert all(a.completed <= b.completed for a, b in zip(events, events[1:]))


def write_set(tmp_path):
    builder = rars.RarBuilder(version="rar50", level=0, volume_size=64 * 1024)
    builder.add_bytes(PAYLOAD, "large.bin")
    builder.add_bytes(b"small", "small.txt")
    tmp_path.mkdir(exist_ok=True)
    return builder.write(tmp_path / "set.part01.rar")


def test_a_set_from_a_generator_claims_no_total_before_its_last_volume(tmp_path):
    paths = write_set(tmp_path)
    assert len(paths) > 3
    events = []

    def later_volumes():
        for path in paths[1:]:
            yield path

    def record(event):
        events.append((event.volume_index, event.total, event.percentage, event.completed))

    with rars.RarFile(paths[0]) as archive:
        archive.testrar(progress=record, volumes=later_volumes())

    before_last = [event for event in events if event[0] < len(paths) - 1]
    assert before_last
    assert all(total is None and percentage is None for _, total, percentage, _ in before_last)
    volumes = [volume for volume, *_ in events]
    assert volumes == sorted(volumes)
    assert volumes[0] == 0
    assert events[-1] == (len(paths) - 1, len(PAYLOAD) + 5, 100.0, len(PAYLOAD) + 5)


class Stop(Exception):
    pass


def test_a_raising_callback_stops_extraction_and_reaches_the_caller(tmp_path):
    def stop(event):
        raise Stop("enough")

    paths = write_set(tmp_path / "made")
    with rars.RarFile(paths[0]) as archive:
        with pytest.raises(Stop, match="enough"):
            archive.extractall(tmp_path / "out", progress=stop)

    assert not (tmp_path / "out" / "large.bin").exists()


def test_a_callback_raising_on_the_finished_event_still_reaches_the_caller():
    def stop(event):
        if event.completed == event.total and event.percentage == 100.0:
            raise Stop("at the end")

    with pytest.raises(Stop, match="at the end"):
        single_archive().read_many(["large.bin"], progress=stop)


@pytest.mark.parametrize(
    "call, phase, total",
    [
        (lambda archive, progress: archive.read_many(["small.txt", "large.bin"], progress=progress), "reading", len(PAYLOAD) + 5),
        (lambda archive, progress: archive.read("small.txt", progress=progress), "reading", 5),
        (lambda archive, progress: archive.testrar(progress=progress), "testing", len(PAYLOAD) + 5),
    ],
)
def test_reads_and_tests_report_their_phase_against_the_members_they_decode(call, phase, total):
    events = []

    call(single_archive(), events.append)

    assert {event.phase for event in events} == {phase}
    assert all(event.total == total for event in events)
    assert events[-1].completed == total


def test_read_many_with_progress_returns_the_same_bytes_in_request_order():
    archive = single_archive()
    data = archive.read_many(["small.txt", "large.bin", "small.txt"], progress=lambda event: None)

    assert data == [b"small", PAYLOAD, b"small"]


def _vint(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def with_symlink_record(data, name, target=b"target"):
    """Gives the file header of `name` a Unix symlink record, keeping its data area."""
    payload = _vint(1) + _vint(0) + _vint(len(target)) + target
    record = _vint(len(_vint(5) + payload)) + _vint(5) + payload
    for crc_at, body_at, body_end in _headers(data):
        if name not in data[body_at:body_end]:
            continue
        _, cursor = _read_vint(data, body_at)
        kind, cursor = _read_vint(data, cursor)
        flags, cursor = _read_vint(data, cursor)
        if kind != 2:
            continue
        extra = 0
        if flags & 1:
            extra, cursor = _read_vint(data, cursor)
        fields = data[cursor:body_end]
        body = _vint(kind) + _vint(flags | 1) + _vint(extra + len(record)) + fields + record
        header = _vint(len(body)) + body
        return data[:crc_at] + zlib.crc32(header).to_bytes(4, "little") + header + data[body_end:]
    raise AssertionError("no file header names the member")


def test_a_redirection_that_stores_data_reads_the_same_with_progress():
    builder = rars.RarBuilder(version="rar50", level=3)
    builder.add_bytes(PAYLOAD, "large.bin")
    builder.add_bytes(b"small", "small.txt")
    archive = rars.RarFile(with_symlink_record(builder.to_bytes(), b"large.bin"))
    assert archive.readlink("large.bin") == b"target"
    events = []

    assert archive.read("large.bin") == PAYLOAD
    assert archive.read("large.bin", progress=events.append) == PAYLOAD
    assert events[-1].completed == events[-1].total == len(PAYLOAD)
    assert archive.read_many(["small.txt", "large.bin"], progress=lambda event: None) == [
        b"small",
        PAYLOAD,
    ]
    tested = []
    archive.testrar(progress=tested.append)
    assert tested[-1].completed == tested[-1].total == len(PAYLOAD) + 5
    assert all(a.completed <= b.completed for a, b in zip(tested, tested[1:]))


def test_extracting_a_redirection_that_stores_data_makes_no_link(tmp_path):
    builder = rars.RarBuilder(version="rar50", level=3)
    builder.add_bytes(PAYLOAD, "large.bin")
    builder.add_bytes(b"small", "small.txt")
    archive = rars.RarFile(with_symlink_record(builder.to_bytes(), b"large.bin"))

    # Its checksum is the data's, not that of the nothing a link has.
    with pytest.raises(rars.ChecksumError):
        archive.extractall(tmp_path)
    assert not (tmp_path / "large.bin").is_symlink()
    assert not (tmp_path / "large.bin").exists()


def test_a_selection_on_a_set_counts_only_the_selected_member(tmp_path):
    paths = write_set(tmp_path / "made")
    events = []

    with rars.RarFile(paths[0]) as archive:
        archive.extractall(
            tmp_path / "out",
            members=["large.bin"],
            progress=events.append,
        )

    assert events[-1].completed == events[-1].total == len(PAYLOAD)
    assert events[-1].entry_name == b"large.bin"


def test_progress_must_be_callable():
    with pytest.raises(ValueError, match="progress must be callable"):
        single_archive().read("small.txt", progress=3)


def test_read_options_no_longer_carry_progress_or_cancellation():
    with pytest.raises(TypeError):
        rars.ReadOptions(progress=print)
    with pytest.raises(TypeError):
        rars.ReadOptions(cancellation=rars.CancellationToken())


def test_read_many_on_a_set_counts_a_member_after_a_split_one(tmp_path):
    paths = write_set(tmp_path / "made")
    events = []

    with rars.RarFile(paths[0]) as archive:
        data = archive.read_many(
            ["small.txt", "large.bin"], progress=events.append
        )

    assert data == [b"small", PAYLOAD]
    assert {event.phase for event in events} == {"reading"}
    assert events[-1].completed == events[-1].total == len(PAYLOAD) + 5
    assert events[-1].total_entries == 2


def test_a_set_found_by_name_knows_its_total_from_the_first_event(tmp_path):
    paths = write_set(tmp_path / "made")
    events = []

    with rars.RarFile(paths[0]) as archive:
        archive.extractall(tmp_path / "out", progress=events.append)

    assert all(event.total == len(PAYLOAD) + 5 for event in events)
    assert events[0].percentage is not None
    assert events[0].total_entries == 2


def test_a_set_given_as_a_list_knows_its_total_from_the_first_event(tmp_path):
    paths = write_set(tmp_path / "made")
    events = []

    with rars.RarFile(paths[0].read_bytes()) as archive:
        archive.testrar(
            progress=events.append,
            volumes=[path.read_bytes() for path in paths[1:]],
        )

    assert all(event.total == len(PAYLOAD) + 5 for event in events)


def test_a_set_with_a_volume_still_missing_falls_back_to_an_unknown_total(tmp_path):
    paths = write_set(tmp_path / "made")
    paths[-1].unlink()
    events = []

    with rars.RarFile(paths[0]) as archive:
        with pytest.raises(rars.MissingVolume):
            archive.testrar(progress=events.append)

    assert events
    assert all(event.total is None and event.percentage is None for event in events)


def test_reading_from_a_solid_archive_counts_the_members_decoded_for_it():
    builder = rars.RarBuilder(version="rar50", level=3, solid=True)
    builder.add_bytes(PAYLOAD, "large.bin")
    builder.add_bytes(b"small", "small.txt")
    builder.add_bytes(b"after", "after.txt")
    archive = rars.RarFile(builder.to_bytes())
    events = []
    assert archive.read("small.txt", progress=events.append) == b"small"
    assert {event.total for event in events} == {len(PAYLOAD) + 5}
    assert {event.total_entries for event in events} == {2}
    assert events[-1].completed == len(PAYLOAD) + 5
