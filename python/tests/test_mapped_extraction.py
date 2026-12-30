from pathlib import Path
import concurrent.futures
import gc
import os
import random
import sys
import threading
import time

import pytest
import rars
from test_extract_modes import mode_of


def contents(length, seed):
    return random.Random(seed).randbytes(length)


MEMBERS = [
    ("one.bin", contents(3000, 1)),
    ("dir/two.bin", contents(20, 2)),
    ("three.bin", contents(9000, 3)),
    ("empty.bin", b""),
]


def build(tmp_path, members=MEMBERS, level=0, volume_size=4000, version="rar50", **options):
    builder = rars.RarBuilder(version=version, level=level, volume_size=volume_size, **options)
    for index, (name, data) in enumerate(members):
        builder.add_bytes(data, name, mtime=1_600_000_000 + index * 3600, mode=0o640)
    made = tmp_path / "made"
    made.mkdir()
    paths = builder.write(made / "set.part01.rar")
    assert len(paths) > 2
    return [Path(path).read_bytes() for path in paths], [Path(path).name for path in paths]


def pieces(volumes, size, seed):
    out = [
        (index, offset, volume[offset : offset + size])
        for index, volume in enumerate(volumes)
        for offset in range(0, len(volume), size)
    ]
    random.Random(seed).shuffle(out)
    return out


def tree(root):
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file() and ".rars-mapped" not in path.parts
    }


def expected(tmp_path, names):
    out = tmp_path / "expected"
    with rars.RarFile(tmp_path / "made" / names[0]) as archive:
        archive.extractall(out)
    return tree(out)


def test_shuffled_pieces_extract_as_extractall_does(tmp_path):
    volumes, names = build(tmp_path)
    (tmp_path / "incoming").mkdir()
    out = tmp_path / "out"
    with rars.MappedExtraction(out, tmp_path / "admin") as extraction:
        mapped = [extraction.volume(tmp_path / "incoming" / name) for name in names]
        items = pieces(volumes, 400, 7)
        for index, offset, data in items[:-1]:
            mapped[index].write(data, offset)
        assert list((tmp_path / "incoming").iterdir()) == []
        index, offset, data = items[-1]
        mapped[index].write(data, offset)
        status = extraction.status()
        assert status.state is rars.MappedSetState.COMPLETE
        assert [member.state for member in status.members] == ["verified"] * 4
    assert tree(out) == expected(tmp_path, names)
    assert list((tmp_path / "admin").iterdir()) == []


def test_without_an_admin_directory_journals_go_with_the_staged_outputs(tmp_path):
    volumes, names = build(tmp_path)
    (tmp_path / "incoming").mkdir()
    out = tmp_path / "out"
    items = pieces(volumes, 400, 5)
    half = len(items) // 2
    with rars.MappedExtraction(out) as extraction:
        mapped = [extraction.volume(tmp_path / "incoming" / name) for name in names]
        write_all(mapped, items[:half])
    journals = sorted(path.name for path in (out / ".rars-mapped").glob("*.rars-journal"))
    assert journals == sorted(f"{name}.rars-journal" for name in names)
    with rars.MappedExtraction(out) as extraction:
        mapped = [extraction.volume(tmp_path / "incoming" / name) for name in names]
        write_unreceived(mapped, volumes)
        assert extraction.status().state == "complete"
    assert tree(out) == expected(tmp_path, names)
    assert not (out / ".rars-mapped").exists()
    assert list((tmp_path / "incoming").iterdir()) == []


def open_set(tmp_path, names, out="out", incoming="incoming", admin="admin", **volume):
    (tmp_path / incoming).mkdir(exist_ok=True)
    extraction = rars.MappedExtraction(tmp_path / out, tmp_path / admin)
    mapped = [extraction.volume(tmp_path / incoming / name, **volume) for name in names]
    return extraction, mapped


def write_all(mapped, items):
    for index, offset, data in items:
        mapped[index].write(data, offset)


def write_unreceived(mapped, volumes):
    for volume, data in zip(mapped, volumes):
        offset = 0
        for start, length in volume.received() + [(len(data), 0)]:
            if offset < start:
                volume.write(data[offset:start], offset)
            offset = max(offset, start + length)


@pytest.mark.parametrize("version", ["rar50", "rar29"])
def test_both_families_report_members_as_rarinfo(tmp_path, version):
    volumes, names = build(tmp_path, version=version)
    extraction, mapped = open_set(tmp_path, names)
    write_all(mapped, pieces(volumes, 500, 3))
    with rars.RarFile(tmp_path / "made" / names[0]) as archive:
        listed = {info.filename: info for info in archive.infolist()}
    infos = extraction.infolist()
    assert [info.filename for info in infos] == [name for name, _ in MEMBERS]
    for info in infos:
        assert isinstance(info, rars.RarInfo)
        assert info.file_size == listed[info.filename].file_size
        assert info.CRC == listed[info.filename].CRC
        assert info.mtime_ns == listed[info.filename].mtime_ns
        assert info.is_stored is listed[info.filename].is_stored is True
        assert info.is_link is listed[info.filename].is_link is False
    assert infos == extraction.infolist()
    assert tree(tmp_path / "out") == expected(tmp_path, names)
    extraction.close()


@pytest.mark.parametrize("mtime_ns", [-315_521_755_000_000_100, 7_258_215_845_123_456_700])
def test_times_past_32_bits_are_listed_as_rarfile_lists_them(tmp_path, mtime_ns):
    builder = rars.RarBuilder(level=0)
    builder.add_bytes(b"time", "file")
    builder.set_times("file", mtime_ns=mtime_ns)
    volume = builder.to_bytes()
    listed = rars.RarFile(volume).getinfo("file")
    extraction, mapped = open_set(tmp_path, ["set.rar"])
    mapped[0].write(volume, 0)
    (info,) = extraction.infolist()
    assert info.mtime_ns == listed.mtime_ns == mtime_ns
    assert info.date_time == listed.date_time
    assert info.date_time is not None
    extraction.close()


def test_writes_from_many_threads_give_the_same_outputs(tmp_path):
    volumes, names = build(tmp_path)
    want = expected(tmp_path, names)
    for threads in (1, 2, 8):
        extraction, mapped = open_set(
            tmp_path, names, out=f"out{threads}", incoming=f"in{threads}", admin=f"admin{threads}"
        )
        with concurrent.futures.ThreadPoolExecutor(threads) as pool:
            list(pool.map(lambda item: mapped[item[0]].write(item[2], item[1]), pieces(volumes, 300, threads)))
        assert extraction.status().state == "complete"
        assert tree(tmp_path / f"out{threads}") == want
        extraction.close()


def test_a_middle_volume_written_last_parks_the_later_parts(tmp_path):
    volumes, names = build(tmp_path)
    extraction, mapped = open_set(tmp_path, names)
    for index in [0, *range(2, len(volumes))]:
        mapped[index].write(volumes[index], 0)
    assert extraction.status().state != "complete"
    needed = extraction.status().needed
    assert needed and all(volume is mapped[1] for volume, _, _ in needed)
    mapped[1].write(volumes[1], 0)
    assert extraction.status().state == "complete"
    assert tree(tmp_path / "out") == expected(tmp_path, names)


def test_a_restart_carries_on_to_the_same_outputs(tmp_path):
    volumes, names = build(tmp_path)
    items = pieces(volumes, 400, 11)
    half = len(items) // 2
    extraction, mapped = open_set(tmp_path, names)
    write_all(mapped, items[:half])
    extraction.close()
    with pytest.raises(ValueError):
        mapped[0].write(b"x", 0)
    assert list((tmp_path / "incoming").iterdir()) == []
    assert sorted(path.name for path in (tmp_path / "admin").iterdir()) == sorted(
        f"{name}.rars-journal" for name in names
    )

    extraction, mapped = open_set(tmp_path, names)
    write_unreceived(mapped, volumes)
    write_all(mapped, items[half:])
    assert extraction.finish().state == "complete"
    assert tree(tmp_path / "out") == expected(tmp_path, names)


def test_held_bytes_spill_past_the_budget_and_a_restart_leaves_them_out_of_received(tmp_path):
    volumes, names = build(tmp_path)
    # Every volume's later half first, so most of it waits on headers.
    items = [(index, len(volume) // 2, volume[len(volume) // 2 :]) for index, volume in enumerate(volumes)]
    (tmp_path / "incoming").mkdir()
    extraction = rars.MappedExtraction(tmp_path / "out", tmp_path / "admin", hold_budget=1000)
    mapped = [extraction.volume(tmp_path / "incoming" / name) for name in names]
    write_all(mapped, items)
    held = extraction.status().held
    assert held > 1000
    assert any(path.name.endswith(".rars-spill") for path in (tmp_path / "admin").iterdir())
    extraction.close()
    assert not any(path.name.endswith(".rars-spill") for path in (tmp_path / "admin").iterdir())

    extraction, mapped = open_set(tmp_path, names)
    assert sum(length for volume in mapped for _, length in volume.received()) < sum(map(len, volumes)) - held
    write_unreceived(mapped, volumes)
    status = extraction.finish()
    assert status.state == "complete"
    assert status.held == 0
    assert tree(tmp_path / "out") == expected(tmp_path, names)


@pytest.mark.parametrize("hold_budget", [None, 0])
def test_a_stopped_set_keeps_what_it_holds_when_it_closes(tmp_path, hold_budget):
    volumes, names = build(tmp_path, LONG[-1:], level=3, volume_size=5000)
    extraction = rars.MappedExtraction(tmp_path / "out", tmp_path / "admin", hold_budget=hold_budget)
    mapped = [extraction.volume(tmp_path / name) for name in names]
    # Its first header comes first, so nothing is spilled before it has stopped.
    order = sorted(pieces(volumes, 700, 3), key=lambda piece: piece[:2] != (0, 0))
    items = until_it_stops(extraction, mapped, order)
    write_all(mapped, items[: len(items) // 2])
    extraction.close()

    extraction, mapped = open_set(tmp_path, names)
    received = sum(length for volume in mapped for _, length in volume.received())
    assert received == sum(map(len, volumes)) - sum(len(data) for _, _, data in items[len(items) // 2 :])
    write_all(mapped, items[len(items) // 2 :])
    extraction.extract_rest()
    assert extraction.status().state == "complete"
    assert tree(tmp_path / "out") == expected(tmp_path, names)
    extraction.close()


def test_a_corrupt_member_fails_and_verifies_once_rewritten(tmp_path):
    volumes, names = build(tmp_path)
    with rars.RarFile(volumes[0]) as archive:
        first = archive.infolist()[0]
    # The first member's data starts right after its header; damage a byte well inside it.
    at = volumes[0].index(MEMBERS[0][1][:64]) + 100
    damaged = bytearray(volumes[0])
    damaged[at] ^= 0xFF
    extraction, mapped = open_set(tmp_path, names)
    mapped[0].write(bytes(damaged), 0)
    for index in range(1, len(volumes)):
        mapped[index].write(volumes[index], 0)

    failed = [event for event in extraction.events() if event.kind == "member_failed"]
    assert [(event.member.filename, event.failure) for event in failed] == [(first.filename, "checksum")]
    status = extraction.status()
    assert status.state == "needs_repair"
    broken = status.members[0]
    assert broken.state == rars.MappedMemberState.FAILED
    assert broken.staged is not None and broken.staged.exists()

    mapped[0].write(volumes[0][at : at + 1], at)
    verified = [event for event in extraction.events() if event.kind == "member_verified"]
    assert [event.member.filename for event in verified] == [first.filename]
    assert verified[0].path == tmp_path / "out" / first.filename
    assert extraction.status().state == "complete"
    assert tree(tmp_path / "out") == expected(tmp_path, names)


def test_a_corrupt_header_stops_until_it_is_written_again(tmp_path):
    volumes, names = build(tmp_path)
    # The second volume's first file header sits right after its main header.
    at = 40
    damaged = bytearray(volumes[1])
    damaged[at] ^= 0xFF
    extraction, mapped = open_set(tmp_path, names)
    for index in range(len(volumes)):
        mapped[index].write(bytes(damaged) if index == 1 else volumes[index], 0)
    stopped = [event for event in extraction.events() if event.kind == "stopped"]
    assert stopped and stopped[0].stop.kind == rars.MappedStopKind.HEADER_CHECKSUM
    assert stopped[0].stop.volume is mapped[1]
    assert extraction.status().state == "needs_repair"

    mapped[1].write(volumes[1][at : at + 1], at)
    assert "resumed" in [event.kind for event in extraction.events()]
    assert extraction.status().state == "complete"
    assert tree(tmp_path / "out") == expected(tmp_path, names)


MIXED = [
    ("first.bin", contents(5000, 30)),
    ("text.txt", b"compressible " * 800),
    ("last.bin", contents(2500, 31)),
]


@pytest.mark.parametrize("version", ["rar50", "rar29"])
def test_members_from_a_stop_on_are_extracted_by_extract_rest(tmp_path, version):
    volumes, names = build(tmp_path, MIXED, level=3, volume_size=3000, version=version)
    extraction, mapped = open_set(tmp_path, names)
    write_all(mapped, sorted(pieces(volumes, 400, 5)))
    status = extraction.status()
    assert status.stop.kind == "not_stored"
    assert status.stop.name == "text.txt"
    assert status.members[0].state == "verified"

    written = extraction.extract_rest()

    assert {path.name for path in written} == {"text.txt", "last.bin"}
    assert tree(tmp_path / "out") == expected(tmp_path, names)
    assert extraction.status().state == "complete"


def test_a_compressed_set_stops_holding_everything_it_received(tmp_path):
    words = random.Random(1).choices([b"alpha ", b"beta ", b"gamma ", b"delta "], k=20_000)
    volumes, names = build(tmp_path, [("text.txt", b"".join(words))], level=3, volume_size=1000)
    extraction, mapped = open_set(tmp_path, names)
    write_all(mapped, pieces(volumes, 300, 2))
    assert extraction.status().state is rars.MappedSetState.STOPPED
    assert extraction.status().stop.kind == "not_stored"
    assert tree(tmp_path / "out") == {}
    for volume, data in zip(mapped, volumes):
        assert volume.read(0, len(data)) == data
    extraction.close()


def test_an_adopted_file_is_taken_in_and_carries_on_through_the_mapped_volume(tmp_path):
    volumes, names = build(tmp_path)
    (tmp_path / "incoming").mkdir()
    present = []
    for name, volume in zip(names, volumes):
        half = len(volume) // 2
        (tmp_path / "incoming" / name).write_bytes(volume[:half])
        present.append((0, half))
    extraction = rars.MappedExtraction(tmp_path / "out", tmp_path / "admin")
    mapped = [
        extraction.volume(tmp_path / "incoming" / name, present=(ranges for ranges in [half]))
        for name, half in zip(names, present)
    ]
    assert list((tmp_path / "incoming").iterdir()) == []
    for volume, data in zip(mapped, volumes):
        half = len(data) // 2
        volume.write(data[half:], half)
    assert extraction.status().state == "complete"
    assert tree(tmp_path / "out") == expected(tmp_path, names)


def test_a_volume_reports_its_furthest_byte_until_its_size_is_set_once(tmp_path):
    volumes, names = build(tmp_path)
    extraction, mapped = open_set(tmp_path, names)
    volume = mapped[0]
    volume.write(volumes[0][:10], 100)
    assert volume.size == 110
    volume.set_size(len(volumes[0]))
    assert volume.size == len(volumes[0])
    with pytest.raises(ValueError):
        volume.set_size(len(volumes[0]))
    extraction.close(remove=True)


def test_closing_with_remove_leaves_nothing(tmp_path):
    volumes, names = build(tmp_path)
    extraction, mapped = open_set(tmp_path, names)
    write_all(mapped, pieces(volumes, 400, 1)[:20])
    assert extraction.status().members[1].state == "verified"
    extraction.close(remove=True)
    assert list((tmp_path / "admin").iterdir()) == []
    assert not (tmp_path / "out" / ".rars-mapped").exists()
    with pytest.raises(ValueError):
        extraction.status()


def test_rename_renames_the_journal(tmp_path):
    volumes, names = build(tmp_path)
    extraction, mapped = open_set(tmp_path, names)
    mapped[0].write(volumes[0][:100], 0)
    moved = tmp_path / "incoming" / "renamed.bin"
    mapped[0].rename(moved)
    assert mapped[0].path == str(moved)
    assert not moved.exists()
    assert (tmp_path / "admin" / "renamed.bin.rars-journal").exists()
    mapped[0].close()
    for index, volume in enumerate(volumes):
        mapped[index].write(volume, 0)
    assert extraction.status().state == "complete"
    assert tree(tmp_path / "out") == expected(tmp_path, names)



@pytest.mark.parametrize("version", ["rar50", "rar29"])
def test_reading_back_gives_each_volume_as_received(tmp_path, version):
    volumes, names = build(tmp_path, volume_size=150_000, members=[("big.bin", contents(400_000, 9))], version=version)
    extraction, mapped = open_set(tmp_path, names)
    items = pieces(volumes, 1000, 4)
    # The last volume's last byte is in its end block, so the set stays open to read back.
    last = len(volumes) - 1
    end = len(volumes[last]) - 1
    held = [(index, offset, data) for index, offset, data in items if (index, offset + len(data)) == (last, end + 1)]
    rest = [item for item in items if item not in held]
    assert len(held) == 1
    index, offset, data = held[0]
    rest.append((index, offset, data[:-1]))

    half = len(rest) // 2
    write_all(mapped, rest[:half])
    for number, volume in enumerate(volumes):
        want = bytearray(len(volume))
        for index, offset, data in rest[:half]:
            if index == number:
                want[offset : offset + len(data)] = data
        assert read_back_reverse(mapped[number], len(volume)) == want

    write_all(mapped, rest[half:])
    assert [member.state for member in extraction.status().members] == ["verified"]
    for volume, data in zip(mapped, volumes):
        got = read_back_reverse(volume, len(data))
        assert got == (data[:-1] + b"\0" if volume is mapped[last] else data)


def read_back_reverse(volume, length, chunk=64 * 1024):
    offsets = list(range(0, length, chunk))
    parts = {offset: volume.read(offset, min(chunk, length - offset)) for offset in reversed(offsets)}
    return b"".join(parts[offset] for offset in offsets)


def open_but_the_end(volumes):
    # Every piece but the last volume's last byte, in its end block, so the set stays open.
    last = len(volumes) - 1
    items = []
    for index, offset, data in pieces(volumes, 700, 6):
        if (index, offset + len(data)) == (last, len(volumes[last])):
            data = data[:-1]
        items.append((index, offset, data))
    want = [*volumes[:last], volumes[last][:-1] + b"\0"]
    return items, want


def test_a_recovery_record_reads_back_and_stays_out_of_every_output(tmp_path):
    volumes, names = build(tmp_path, volume_size=20_000, members=[("big.bin", contents(50_000, 12))], recovery_percent=5)
    extraction, mapped = open_set(tmp_path, names)
    items, want = open_but_the_end(volumes)
    write_all(mapped, items)
    assert extraction.status().members[0].state == "verified"
    assert tree(tmp_path / "out") == expected(tmp_path, names)
    for volume, data in zip(mapped, want):
        assert read_back_reverse(volume, len(data)) == data


def test_reading_back_after_a_restart_gives_the_same_bytes(tmp_path):
    volumes, names = build(tmp_path)
    items, want = open_but_the_end(volumes)
    extraction, mapped = open_set(tmp_path, names)
    write_all(mapped, items)
    extraction.close()
    extraction, mapped = open_set(tmp_path, names)
    received = [volume.received() for volume in mapped]
    for index, offset, data in items:
        for start, length in received[index]:
            if start <= offset and offset + len(data) <= start + length:
                break
        else:
            mapped[index].write(data, offset)
    for volume, data in zip(mapped, want):
        assert read_back_reverse(volume, len(data)) == data


@pytest.mark.parametrize("level", [0, 3])
def test_a_complete_set_told_to_keep_its_journals_reads_back_until_closed_with_remove(tmp_path, level):
    volumes, names = build(tmp_path, MIXED, level=level, volume_size=3000)

    def opened():
        extraction = rars.MappedExtraction(tmp_path / "out", tmp_path / "admin", keep_journals=True)
        return extraction, [extraction.volume(tmp_path / name) for name in names]

    extraction, mapped = opened()
    write_all(mapped, pieces(volumes, 400, 5))
    if level:
        extraction.extract_rest()
    assert extraction.status().state == "complete"
    for restarted in (False, True):
        for volume, data in zip(mapped, volumes):
            assert read_back_reverse(volume, len(data)) == data
        extraction.close()
        extraction, mapped = opened()

    extraction.close(remove=True)
    assert list((tmp_path / "admin").iterdir()) == []
    assert tree(tmp_path / "out") == expected(tmp_path, names)


def barely_compressible():
    clip = bytearray(random.Random(6).randbytes(17 << 20))
    for at in range(0, len(clip), 5000):
        clip[at : at + 40] = b"a phrase that comes again now and again."
    return bytes(clip)


@pytest.mark.parametrize("password", [None, "secret"])
def test_a_set_told_to_rebuild_packed_data_keeps_small_journals_that_read_back_whole(tmp_path, password):
    clip = barely_compressible()
    volumes, names = build(
        tmp_path, [("clip.mkv", clip)], level=1, volume_size=4 << 20, password=password
    )

    def opened():
        extraction = rars.MappedExtraction(
            tmp_path / "out",
            tmp_path / "admin",
            password=password,
            hold_budget=0,
            keep_journals=True,
            rebuild_packed=True,
        )
        return extraction, [extraction.volume(tmp_path / name) for name in names]

    extraction, mapped = opened()
    write_all(mapped, pieces(volumes, 700_000, 5))
    extraction.extract_rest()
    assert (tmp_path / "out" / "clip.mkv").read_bytes() == clip
    kept = sum(path.stat().st_size for path in (tmp_path / "admin").iterdir())
    assert kept * 5 < sum(map(len, volumes))
    for restarted in (False, True):
        for volume, data in zip(mapped, volumes):
            assert volume.received() == [(0, len(data))]
            assert read_back_reverse(volume, len(data)) == data
        extraction.close()
        extraction, mapped = opened()

    extraction.close(remove=True)
    assert list((tmp_path / "admin").iterdir()) == []


def test_held_data_is_let_go_of_as_it_is_decoded_and_never_journaled(tmp_path):
    clip = barely_compressible()
    volumes, names = build(tmp_path, [("clip.mkv", clip)], level=1, volume_size=4 << 20)
    extraction = rars.MappedExtraction(
        tmp_path / "out",
        tmp_path / "admin",
        hold_budget=0,
        keep_journals=True,
        rebuild_packed=True,
    )
    mapped = [extraction.volume(tmp_path / name, size=len(data)) for name, data in zip(names, volumes)]
    items = pieces(volumes, 700_000, 5)
    items.sort(key=lambda item: item[:2])
    write_all(mapped, items[:1])
    assert extraction.status().memory == 0
    extraction.set_hold_budget(100 << 20)
    write_all(mapped, items[1:-1])
    held = extraction.status().memory
    assert held == sum(len(data) for _, _, data in items[1:-1])
    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        extracting = pool.submit(extraction.extract_rest)
        try:
            deadline = time.monotonic() + 60
            while extraction.status().memory > held / 2:
                assert time.monotonic() < deadline
                time.sleep(0.01)
        finally:
            write_all(mapped, items[-1:])
        extracting.result()
    assert (tmp_path / "out" / "clip.mkv").read_bytes() == clip
    assert extraction.status().memory == 0
    kept = sum(path.stat().st_size for path in (tmp_path / "admin").iterdir())
    assert kept * 5 < sum(map(len, volumes))
    for volume, data in zip(mapped, volumes):
        assert read_back_reverse(volume, len(data)) == data
    extraction.close(remove=True)
    with pytest.raises(ValueError):
        extraction.set_hold_budget(0)


def test_a_set_told_not_to_rebuild_packed_data_any_more_keeps_its_journals(tmp_path):
    clip = barely_compressible()
    volumes, names = build(tmp_path, [("clip.mkv", clip)], level=1, volume_size=4 << 20)
    extraction = rars.MappedExtraction(
        tmp_path / "out",
        tmp_path / "admin",
        hold_budget=0,
        keep_journals=True,
        rebuild_packed=True,
    )
    mapped = [extraction.volume(tmp_path / name) for name in names]
    write_all(mapped, pieces(volumes, 700_000, 5))
    extraction.set_rebuild_packed(False)
    extraction.extract_rest()
    assert (tmp_path / "out" / "clip.mkv").read_bytes() == clip
    assert sum(path.stat().st_size for path in (tmp_path / "admin").iterdir()) > sum(map(len, volumes))
    extraction.close(remove=True)
    with pytest.raises(ValueError):
        extraction.set_rebuild_packed(True)


def test_a_wholly_missing_volume_is_created_and_written_later(tmp_path):
    volumes, names = build(tmp_path)
    missing = 1
    (tmp_path / "incoming").mkdir()
    extraction = rars.MappedExtraction(tmp_path / "out", tmp_path / "admin")
    mapped = {
        index: extraction.volume(tmp_path / "incoming" / name, size=len(volumes[index]))
        for index, name in enumerate(names)
        if index != missing
    }
    write_all(mapped, [item for item in pieces(volumes, 500, 2) if item[0] != missing])
    assert extraction.finish().state != "complete"
    # As a PAR2 repair's Create would: a new volume, then its blocks written.
    mapped[missing] = extraction.volume(tmp_path / "incoming" / names[missing], size=len(volumes[missing]))
    mapped[missing].write(volumes[missing], 0)
    assert extraction.status().state == "complete"
    assert tree(tmp_path / "out") == expected(tmp_path, names)


def test_reads_racing_writes_return_only_what_was_written(tmp_path):
    volumes, names = build(tmp_path, volume_size=60_000, members=[("big.bin", contents(200_000, 13))])
    items, want = open_but_the_end(volumes)
    extraction, mapped = open_set(tmp_path, names)
    done = threading.Event()
    seen = []

    def reader():
        while not done.is_set():
            for volume, data in zip(mapped, want):
                got = volume.read(0, len(data))
                seen.append(all(byte in (0, original) for byte, original in zip(got, data)))

    threads = [threading.Thread(target=reader) for _ in range(2)]
    for thread in threads:
        thread.start()
    write_all(mapped, items)
    done.set()
    for thread in threads:
        thread.join()
    assert seen and all(seen)
    for volume, data in zip(mapped, want):
        assert read_back_reverse(volume, len(data)) == data


@pytest.mark.parametrize("version", ["rar50", "rar29"])
@pytest.mark.parametrize("header_encryption", [False, True])
def test_an_encrypted_set_extracts_with_its_password(tmp_path, version, header_encryption):
    volumes, names = build(
        tmp_path, version=version, password="secret", encrypt_headers=header_encryption
    )
    (tmp_path / "incoming").mkdir()
    out = tmp_path / "out"
    with rars.MappedExtraction(out, tmp_path / "admin", password="secret") as extraction:
        mapped = [
            extraction.volume(tmp_path / "incoming" / name, name_hint=name) for name in names
        ]
        for index, offset, data in pieces(volumes, 333, 9):
            mapped[index].write(data, offset)
        status = extraction.finish()
        assert status.state == "complete"
    with rars.RarFile(tmp_path / "made" / names[0], password="secret") as archive:
        archive.extractall(tmp_path / "expected")
    assert tree(out) == tree(tmp_path / "expected")


@pytest.mark.parametrize("version", ["rar50", "rar29"])
def test_encrypted_members_are_listed_as_rarfile_lists_them(tmp_path, version):
    volumes, names = build(tmp_path, version=version, password="secret")
    (tmp_path / "incoming").mkdir()
    with rars.MappedExtraction(tmp_path / "out", tmp_path / "admin", password="secret") as extraction:
        for name, data in zip(names, volumes):
            extraction.volume(tmp_path / "incoming" / name).write(data, 0)
        listed = [(info.filename, info.is_encrypted) for info in extraction.infolist()]
    with rars.RarFile(tmp_path / "made" / names[0], password="secret") as archive:
        assert listed == [(info.filename, info.is_encrypted) for info in archive.infolist()]
    assert all(encrypted for _, encrypted in listed)


def test_an_encrypted_member_without_the_password_fails_and_stays_in_the_journals(tmp_path):
    volumes, names = build(tmp_path, password="secret")
    extraction, mapped = open_set(tmp_path, names)
    with extraction:
        for index, offset, data in pieces(volumes, 500, 3):
            mapped[index].write(data, offset)
        failures = [
            event.failure
            for event in extraction.events()
            if event.kind == rars.MappedEventKind.MEMBER_FAILED
        ]
        assert failures and set(failures) == {rars.MemberFailureKind.PASSWORD}
        assert extraction.status().state is rars.MappedSetState.NEEDS_PASSWORD
        for index, volume in enumerate(volumes):
            assert mapped[index].read(0, len(volume)) == volume


def open_with_outputs_blocked(tmp_path, names):
    extraction, mapped = open_set(tmp_path, names)
    # A file where the directory of the staged outputs goes, so none can be made.
    blocker = tmp_path / "out" / ".rars-mapped"
    if blocker.exists():
        blocker.rmdir()
    blocker.write_bytes(b"")

    def unblock():
        blocker.unlink()
        blocker.mkdir()

    return extraction, mapped, unblock


def test_a_failed_write_names_the_volume_and_range_that_did_not_land(tmp_path):
    volumes, names = build(tmp_path, members=[("big.bin", contents(20_000, 1))])
    start = volumes[0].index(contents(20_000, 1)[:32])
    extraction, mapped, unblock = open_with_outputs_blocked(tmp_path, names)
    for volume, data in zip(mapped[1:], volumes[1:]):
        volume.write(data, 0)

    # The headers land, and place what the other volumes hold.
    with pytest.raises(rars.MappedWriteError) as raised:
        mapped[0].write(volumes[0][:start], 0)
    error = raised.value
    assert isinstance(error, OSError) and error.errno
    assert error.is_held is True
    assert error.volume in mapped[1:]
    assert Path(error.volume.path).name in str(error)
    held = volumes[mapped.index(error.volume)]
    assert 0 < error.offset < error.offset + error.length <= len(held)
    assert mapped[0].received() == [(0, start)]

    with pytest.raises(rars.MappedWriteError) as raised:
        mapped[0].write(volumes[0][start:], start)
    assert raised.value.is_held is False
    assert raised.value.volume is mapped[0]
    assert raised.value.offset == start

    unblock()
    mapped[0].write(volumes[0][start:], start)
    assert extraction.finish().state == "complete"
    assert tree(tmp_path / "out") == expected(tmp_path, names)


def test_a_failed_write_names_its_volume_once_the_extraction_object_is_gone(tmp_path):
    volumes, names = build(tmp_path)
    extraction, mapped = open_set(tmp_path, names)
    volume = mapped[0]
    del extraction, mapped
    gc.collect()
    with pytest.raises(rars.MappedWriteError, match=names[0]) as raised:
        volume.write(b"data", 2**64 - 2)
    assert raised.value.volume is volume
    volume.write(volumes[0], 0)


def test_offsets_and_lengths_no_volume_has_are_refused(tmp_path):
    volumes, names = build(tmp_path)
    extraction, mapped = open_set(tmp_path, names)
    for length in (2**50, 2**62, 2**63):
        with pytest.raises((MemoryError, OverflowError)):
            mapped[0].read(0, length)
    with pytest.raises(rars.MappedWriteError):
        mapped[0].write(b"data", 2**64 - 2)
    for volume, data in zip(mapped, volumes):
        volume.write(data, 0)
    assert extraction.status().state == "complete"


@pytest.mark.parametrize(
    "call",
    [
        lambda volume: volume.size,
        lambda volume: volume.path,
        lambda volume: volume.close(),
        lambda volume: volume.received(),
        lambda volume: volume.read(0, 16),
    ],
    ids=["size", "path", "close", "received", "read"],
)
def test_a_volume_call_lets_another_thread_run(tmp_path, call):
    volumes, names = build(tmp_path)
    extraction, mapped = open_set(tmp_path, names)
    mapped[0].write(volumes[0], 0)
    ran = threading.Event()
    gate = threading.Lock()

    def other():
        gate.acquire()
        ran.set()

    interval = sys.getswitchinterval()
    # Longer than the test, so the other thread runs only while a call has let go of the GIL.
    sys.setswitchinterval(3600)
    try:
        gate.acquire()
        thread = threading.Thread(target=other)
        thread.start()
        gate.release()
        deadline = time.monotonic() + 20
        while not ran.is_set() and time.monotonic() < deadline:
            call(mapped[0])
        let_go = ran.is_set()
    finally:
        sys.setswitchinterval(interval)
    thread.join()
    assert let_go


def test_an_event_names_a_volume_still_being_added(tmp_path):
    builder = rars.RarBuilder(level=3)
    builder.add_bytes(b"compressible " * 2000, "a.txt")
    path = tmp_path / "set.part01.rar"
    path.write_bytes(builder.to_bytes() + bytes(48 << 20))
    extraction = rars.MappedExtraction(tmp_path / "out", tmp_path / "admin")
    events = []
    added = threading.Event()

    def poll():
        while not added.is_set():
            events.extend(extraction.events())

    thread = threading.Thread(target=poll)
    thread.start()
    try:
        mapped = extraction.volume(path, present=[(0, path.stat().st_size)])
    finally:
        added.set()
        thread.join()
    events.extend(extraction.events())
    assert [event.kind for event in events] == ["stopped"]
    assert events[0].stop.volume is mapped
    extraction.close(remove=True)


def test_closing_with_remove_finishes_what_an_earlier_close_left(tmp_path):
    volumes, names = build(tmp_path)
    admin = tmp_path / "admin"

    def started():
        extraction, mapped = open_set(tmp_path, names)
        for volume, data in zip(mapped[:-1], volumes):
            volume.write(data, 0)
        return extraction, mapped

    def left():
        return [path for path in admin.iterdir()] + list((tmp_path / "out").glob(".rars-mapped/*"))

    extraction, mapped = started()
    extraction.close()
    assert left()
    extraction.close(remove=True)
    assert left() == []

    extraction, mapped = started()
    mapped[0].close()
    journal = admin / f"{names[0]}.rars-journal"
    journal.rename(tmp_path / "aside")
    journal.mkdir()
    with pytest.raises(OSError):
        extraction.close(remove=True)
    journal.rmdir()
    extraction.close(remove=True)
    assert left() == []
    extraction.close()
    assert left() == []


def test_a_closed_extraction_refuses_every_call_but_close(tmp_path):
    volumes, names = build(tmp_path)
    extraction, mapped = open_set(tmp_path, names)
    extraction.close()
    for call in (
        lambda: extraction.volume(tmp_path / "other.rar"),
        extraction.events,
        extraction.status,
        extraction.finish,
        extraction.extract_rest,
        extraction.infolist,
        extraction.__enter__,
        lambda: mapped[0].path,
        lambda: mapped[0].size,
        lambda: mapped[0].set_size(1),
        lambda: mapped[0].write(b"data", 0),
        lambda: mapped[0].read(0, 1),
        mapped[0].received,
        lambda: mapped[0].rename(tmp_path / "renamed.rar"),
        mapped[0].__rars_positional_io__,
    ):
        with pytest.raises(ValueError, match="closed"):
            call()
    mapped[0].close()
    extraction.close()


def test_closing_ends_an_extract_rest_that_waits_for_bytes(tmp_path):
    text = b"compressible " * 200 + contents(5000, 21)
    volumes, _ = build(tmp_path, [("a.bin", text)], level=3, volume_size=1000)
    extraction = rars.MappedExtraction(tmp_path / "out")
    volume = extraction.volume(tmp_path / "set.part1.rar")
    volume.write(volumes[0], 0)
    assert extraction.status().stop is not None
    raised = []

    def extract():
        with pytest.raises(ValueError) as error:
            extraction.extract_rest()
        raised.append(error)

    thread = threading.Thread(target=extract)
    thread.start()
    thread.join(0.1)
    assert thread.is_alive()
    extraction.close()
    thread.join(10)
    assert not thread.is_alive() and raised


def test_a_set_whose_last_volume_never_comes_is_not_extracted_as_if_it_ended_there(tmp_path):
    members = [(name, contents(1500, 3).translate(bytes(i & 63 for i in range(256)))) for name in ("one", "two", "three")]
    between_members = 0
    for volume_size in range(1200, 1330, 7):
        root = tmp_path / str(volume_size)
        root.mkdir()
        volumes, names = build(root, members, level=3, volume_size=volume_size)
        extraction, mapped = open_set(root, names)
        for volume, data in list(zip(mapped, volumes))[:-1]:
            volume.write(data, 0)
        extraction.finish()
        with pytest.raises((rars.MissingVolume, rars.BadRarFile)) as error:
            extraction.extract_rest()
        between_members += error.type is rars.MissingVolume
        assert extraction.status().state != "complete"
        mapped[-1].write(volumes[-1], 0)
        extraction.extract_rest()
        assert extraction.status().state == "complete"
        assert tree(root / "out") == expected(root, names)
        extraction.close()
    assert between_members


def test_finishing_ends_an_extract_rest_that_waits_and_it_can_be_called_again(tmp_path):
    text = contents(400_000, 21).translate(bytes(i & 63 for i in range(256)))
    volumes, names = build(tmp_path, [("a.txt", text), ("b.txt", text[:9000])], level=3, volume_size=60_000)
    extraction, mapped = open_set(tmp_path, names)
    for volume, data in list(zip(mapped, volumes))[:-1]:
        volume.write(data, 0)
    mapped[-1].write(volumes[-1][:900], 0)
    raised = []

    def extract():
        with pytest.raises(ValueError) as error:
            extraction.extract_rest()
        raised.append(error)

    thread = threading.Thread(target=extract)
    thread.start()
    thread.join(0.2)
    assert thread.is_alive()
    extraction.finish()
    thread.join(10)
    assert not thread.is_alive() and raised
    assert not [path for path in (tmp_path / "out").rglob("*") if path.is_file()]
    mapped[-1].write(volumes[-1][900:], 900)
    extraction.extract_rest()
    assert extraction.status().state == "complete"
    assert tree(tmp_path / "out") == expected(tmp_path, names)
    extraction.close()
    with pytest.raises(ValueError):
        extraction.extract_rest()


def until_it_stops(extraction, mapped, order):
    order = iter(order)
    while extraction.status().stop is None:
        index, offset, data = next(order)
        mapped[index].write(data, offset)
    return list(order)


LONG = [*MIXED, ("long.txt", contents(60_000, 32).translate(bytes(i & 63 for i in range(256))))]


@pytest.mark.parametrize("solid", [False, True])
@pytest.mark.parametrize("writers", [1, 2, 8])
def test_writers_racing_an_extract_rest_give_the_same_outputs(tmp_path, solid, writers):
    volumes, names = build(tmp_path, LONG, level=3, volume_size=5000, solid=solid)
    extraction, mapped = open_set(tmp_path, names)
    order = until_it_stops(extraction, mapped, pieces(volumes, 400, writers))
    assert extraction.status().rest is None
    with concurrent.futures.ThreadPoolExecutor(writers + 1) as pool:
        rest = pool.submit(extraction.extract_rest)
        try:
            for writer in [pool.submit(write_all, mapped, order[start::writers]) for start in range(writers)]:
                writer.result()
            written = rest.result(30)
        finally:
            extraction.close()
    assert tree(tmp_path / "out") == expected(tmp_path, names)
    assert set(written) <= {tmp_path / "out" / name for name, _ in LONG}


@pytest.mark.parametrize("options", [{}, {"solid": True}, {"version": "rar29"}, {"version": "rar20"}])
def test_a_download_throttled_by_what_is_held_ends_for_a_set_over_its_budget(tmp_path, options):
    budget = 6000
    volumes, names = build(tmp_path, LONG, level=3, volume_size=5000, **options)
    assert sum(map(len, volumes)) > 5 * budget
    extraction = rars.MappedExtraction(tmp_path / "out", tmp_path / "admin", hold_budget=budget)
    mapped = [extraction.volume(tmp_path / name, size=len(data)) for name, data in zip(names, volumes)]
    order = until_it_stops(extraction, mapped, pieces(volumes, 700, 3))

    def is_needed(piece, needed):
        index, start, data = piece
        return any(
            volume is mapped[index] and start < offset + length and offset < start + len(data)
            for volume, offset, length in needed
        )

    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        rest = pool.submit(extraction.extract_rest)
        try:
            deadline = time.monotonic() + 30
            extracted = 0
            while order:
                status = extraction.status()
                if status.rest is not None:
                    assert status.rest.extracted >= extracted
                    extracted = status.rest.extracted
                piece = next((piece for piece in order if is_needed(piece, status.needed)), None)
                if piece is None and status.held < budget:
                    piece = order[0]
                if piece is None:
                    assert time.monotonic() < deadline, "stalled"
                    time.sleep(0.001)
                    continue
                order.remove(piece)
                mapped[piece[0]].write(piece[2], piece[1])
            if options.get("version") == "rar20":
                extraction.finish()
            written = rest.result(30)
            status = extraction.status()
        finally:
            extraction.close()
    assert status.state is rars.MappedSetState.COMPLETE
    assert status.held == 0 and status.needed == []
    assert status.rest.extracted == len(written)
    assert status.rest.read == [(volume, len(data)) for volume, data in zip(mapped, volumes)]
    assert tree(tmp_path / "out") == expected(tmp_path, names)


def test_what_an_extract_rest_waits_for_is_needed_and_its_failure_starts_it_over(tmp_path):
    volumes, names = build(tmp_path, LONG, level=3, volume_size=5000)
    extraction, mapped = open_set(tmp_path, names)
    missing = len(volumes) - 2
    for index, (volume, data) in enumerate(zip(mapped, volumes)):
        volume.write(data[:900] if index == missing else data, 0)
        if index == missing:
            volume.write(data[1000:], 1000)
    held = extraction.status().held
    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        rest = pool.submit(extraction.extract_rest)
        try:
            deadline = time.monotonic() + 30
            while not (status := extraction.status()).needed:
                assert time.monotonic() < deadline
            assert status.needed == [(mapped[missing], 900, 100)]
            assert status.rest.read[-1] == (mapped[missing], 900)
            assert status.held == len(volumes[missing]) - 1000 + len(volumes[-1])
        finally:
            extraction.finish()
        with pytest.raises(ValueError):
            rest.result(30)
    status = extraction.status()
    assert (status.rest, status.held, status.needed) == (None, held, [])
    extraction.close()


def extract_mixed(tmp_path, **options):
    volumes, names = build(tmp_path, MIXED, level=3, volume_size=3000)
    extraction = rars.MappedExtraction(tmp_path / "out", tmp_path / "admin", **options)
    mapped = [extraction.volume(tmp_path / name) for name in names]
    write_all(mapped, pieces(volumes, 400, 5))
    # The set stops at a compressed member, so its last ones come from here.
    extraction.extract_rest()
    assert extraction.status().state == "complete"
    return [tmp_path / "out" / name for name, _ in MIXED]


@pytest.mark.skipif(os.name == "nt", reason="modes are Unix only")
@pytest.mark.parametrize("options, mode", [({}, 0o640), ({"restore_modes": False}, 0o644)])
def test_restore_modes_works_as_in_extractall(tmp_path, options, mode):
    umask = os.umask(0o022)
    try:
        paths = extract_mixed(tmp_path, **options)
    finally:
        os.umask(umask)
    assert [mode_of(path) for path in paths] == [mode] * len(MIXED)


@pytest.mark.parametrize("options, restored", [({}, True), ({"restore_times": False}, False)])
def test_restore_times_works_as_in_extractall(tmp_path, options, restored):
    paths = extract_mixed(tmp_path, **options)
    recorded = [1_600_000_000 + index * 3600 for index in range(len(MIXED))]
    assert [os.stat(path).st_mtime == time for path, time in zip(paths, recorded)] == [
        restored
    ] * len(MIXED)


@pytest.mark.parametrize("level", [0, 3])
def test_a_stray_volume_is_left_out_and_can_be_read_back(tmp_path, level):
    members = [("one.bin", contents(9000, 5)), ("two.txt", b"some text " * 900)]
    volumes, names = build(tmp_path, members, level=level, volume_size=2000)
    other = tmp_path / "other"
    other.mkdir()
    another_set, _ = build(other, [("other.bin", contents(9000, 6))], level=0, volume_size=2000)
    strays = {rars.LeftOutKind.NO_SIGNATURE: b"not a RAR volume" * 9, rars.LeftOutKind.NO_PLACE: another_set[1]}
    extraction = rars.MappedExtraction(tmp_path / "out", tmp_path / "admin")
    left_out = [(extraction.volume(tmp_path / f"{kind.value}.rar"), kind) for kind in strays]
    for volume, kind in left_out:
        volume.write(strays[kind], 0)
    for name, data in zip(names, volumes):
        extraction.volume(name).write(data, 0)
    if level:
        assert extraction.status().stop.kind == rars.MappedStopKind.NOT_STORED
        extraction.extract_rest()

    status = extraction.status()
    assert status.state == "complete"
    assert status.left_out == left_out
    assert tree(tmp_path / "out") == expected(tmp_path, names)
    for volume, kind in left_out:
        assert volume.read(0, volume.size) == strays[kind]
    extraction.close()
    assert not list((tmp_path / "admin").iterdir())
