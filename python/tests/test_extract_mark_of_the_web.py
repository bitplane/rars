import os

import pytest
import rars

pytestmark = pytest.mark.skipif(os.name != "nt", reason="alternate data streams are NTFS-only")

ZONE = b"[ZoneTransfer]\r\nZoneId=3\r\n"
DOWNLOADED = ZONE + b"ReferrerUrl=https://example.com/\r\nHostUrl=https://example.com/a.rar\r\n"


def zone(path):
    try:
        with open(f"{path}:Zone.Identifier", "rb") as stream:
            return stream.read()
    except OSError:
        return None


def downloaded(tmp_path, *members, broken=None):
    builder = rars.RarBuilder(level=0)
    for name, data in members:
        builder.add_bytes(data, name)
    data = builder.to_bytes()
    if broken is not None:
        at = data.index(broken)
        data = data[:at] + bytes([data[at] ^ 0xFF]) + data[at + 1 :]
    path = tmp_path / "downloaded.rar"
    path.write_bytes(data)
    try:
        with open(f"{path}:Zone.Identifier", "wb") as stream:
            stream.write(DOWNLOADED)
    except OSError:
        pytest.skip("the temporary directory's drive holds no alternate data streams")
    return path


def test_extracted_files_carry_the_archives_zone_alone_by_default(tmp_path):
    path = downloaded(tmp_path, ("tool.exe", b"MZ"), ("dir/note.txt", b"note"))

    with rars.RarFile(path) as archive:
        archive.extractall(tmp_path / "all")
        archive.extract("tool.exe", tmp_path / "one")

    assert zone(tmp_path / "all/tool.exe") == ZONE
    assert zone(tmp_path / "all/dir/note.txt") == ZONE
    assert zone(tmp_path / "one/tool.exe") == ZONE


def test_everything_carries_the_whole_stream_and_off_none(tmp_path):
    path = downloaded(tmp_path, ("tool.exe", b"MZ"))

    with rars.RarFile(path) as archive:
        archive.extractall(tmp_path / "everything", mark_of_the_web="everything")
        archive.extractall(tmp_path / "off", mark_of_the_web="off")

    assert zone(tmp_path / "everything/tool.exe") == DOWNLOADED
    assert zone(tmp_path / "off/tool.exe") is None


def test_files_a_failed_run_keeps_carry_the_zone(tmp_path):
    path = downloaded(tmp_path, ("tool.exe", b"MZ"), ("broken.txt", b"corrupted below"), broken=b"corrupted below")

    with rars.RarFile(path) as archive, pytest.raises(rars.ChecksumError):
        archive.extractall(tmp_path / "out")

    assert zone(tmp_path / "out/tool.exe") == ZONE
    assert not (tmp_path / "out/broken.txt").exists()


def test_the_stamp_leaves_the_restored_time_alone(tmp_path):
    builder = rars.RarBuilder(level=0)
    builder.add_bytes(b"MZ", "tool.exe", mtime=1_600_000_000)
    path = tmp_path / "downloaded.rar"
    path.write_bytes(builder.to_bytes())
    try:
        with open(f"{path}:Zone.Identifier", "wb") as stream:
            stream.write(ZONE)
    except OSError:
        pytest.skip("the temporary directory's drive holds no alternate data streams")

    with rars.RarFile(path) as archive:
        archive.extractall(tmp_path / "out")

    assert zone(tmp_path / "out/tool.exe") == ZONE
    assert os.stat(tmp_path / "out/tool.exe").st_mtime == 1_600_000_000
