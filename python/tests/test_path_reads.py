import os
from pathlib import Path
import subprocess
import sys
import textwrap

import pytest
import rars

MEMBER_BYTES = 2 << 20
MEMBERS = 64
ARCHIVE_BYTES = MEMBER_BYTES * MEMBERS

PEAK_RSS = textwrap.dedent("""
    import resource, sys
    import rars

    def peak():
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return rss if sys.platform == "darwin" else rss * 1024

    before = peak()
    source = open(sys.argv[1], "rb") if sys.argv[3] == "file" else sys.argv[1]
    archive = rars.RarFile(source)
    opened = peak()
    archive.extractall(sys.argv[2])
    print(opened - before, peak() - opened)
""")


@pytest.mark.skipif(sys.platform == "win32", reason="resource module is POSIX-only")
@pytest.mark.parametrize("format", ["rar29", "rar50"])
@pytest.mark.parametrize("source", ["path", "file"])
def test_open_and_extract_do_not_hold_the_archive_in_memory(tmp_path, format, source):
    builder = rars.RarBuilder(version=format, level=0)
    for index in range(MEMBERS):
        builder.add_bytes(os.urandom(MEMBER_BYTES), f"member{index}")
    archive = tmp_path / "archive.rar"
    builder.write(archive)
    del builder
    output = tmp_path / "out"
    opening, extracting = map(int, subprocess.run(
        [sys.executable, "-c", PEAK_RSS, str(archive), str(output), source],
        check=True, capture_output=True, text=True,
    ).stdout.split())
    assert sum(path.stat().st_size for path in output.iterdir()) == ARCHIVE_BYTES
    assert opening < ARCHIVE_BYTES // 16
    assert extracting < ARCHIVE_BYTES


def test_path_open_parses_cancellably(tmp_path):
    builder = rars.RarBuilder(version="rar50", level=0)
    builder.add_bytes(b"payload", "member")
    archive = tmp_path / "archive.rar"
    builder.write(archive)
    token = rars.CancellationToken()
    token.cancel()
    with pytest.raises(rars.Cancelled):
        rars.RarFile(archive, cancellation=token)
    assert rars.RarFile(archive).read("member") == b"payload"


@pytest.mark.parametrize("format", ["rar14", "rar29", "rar50"])
@pytest.mark.parametrize("as_path", [False, True])
def test_relative_path_survives_working_directory_change(tmp_path, monkeypatch, format, as_path):
    builder = rars.RarBuilder(version=format, level=0)
    builder.add_bytes(b"payload", "member")
    builder.write(tmp_path / "archive.rar")
    monkeypatch.chdir(tmp_path)
    source = Path("archive.rar") if as_path else "archive.rar"
    archive = rars.RarFile(source)
    rewrite = rars.RarBuilder.from_archive(source)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)

    assert archive.read("member") == b"payload"
    archive.extractall("out")
    assert (elsewhere / "out" / "member").read_bytes() == b"payload"
    rewritten = rars.RarFile(rewrite.to_bytes())
    assert rewritten.read("member") == b"payload"


def test_a_closed_archive_refuses_reads_like_a_closed_file(tmp_path):
    builder = rars.RarBuilder(level=0)
    builder.add_bytes(b"payload", "file")
    path = tmp_path / "archive.rar"
    builder.write(path)
    with rars.RarFile(path) as archive:
        assert not archive.closed
        assert archive.namelist() == ["file"]
    assert archive.closed
    for call in (archive.namelist, archive.infolist, archive.testrar, lambda: archive.read("file"),
                 lambda: archive.extractall(tmp_path / "out"), lambda: "file" in archive,
                 lambda: len(archive), lambda: list(archive), lambda: archive.comment,
                 lambda: rars.RarBuilder.from_archive(archive)):
        with pytest.raises(ValueError, match="closed archive"):
            call()
    archive.close()
    assert archive.family == rars.ArchiveFamily.RAR50_PLUS


def open_descriptors():
    return len(os.listdir("/dev/fd"))


@pytest.mark.parametrize("volume_size", [None, 40000])
def test_a_closed_archive_lets_its_volumes_be_replaced(tmp_path, volume_size):
    builder = rars.RarBuilder(level=0, volume_size=volume_size)
    builder.add_bytes(os.urandom(100000), "file")
    volumes = builder.write(tmp_path / ("archive.part1.rar" if volume_size else "archive.rar"))
    counted = os.path.isdir("/dev/fd")
    before = open_descriptors() if counted else 0
    archive = rars.RarFile(volumes[0])
    archive.testrar()
    archive.read("file")
    archive.close()
    if counted:
        assert open_descriptors() == before
    for volume in volumes:
        replacement = tmp_path / "replacement"
        replacement.write_bytes(b"replaced")
        os.replace(replacement, volume)
    assert archive.closed
