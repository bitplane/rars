from pathlib import Path
import os
import shutil
import subprocess

import pytest
import rars


ROOT = Path(__file__).resolve().parents[2]
RAR50_STORED = ROOT / "crates/rars/tests/fixtures/rar50/stored.rar"
RAR50_PASSWORD = ROOT / "crates/rars/tests/fixtures/rar50/password_crc32.rar"


def test_rarfile_lists_and_reads_fixture():
    archive = rars.RarFile(RAR50_STORED)
    names = archive.namelist()

    assert names
    info = archive.getinfo(names[0])
    assert isinstance(info.filename, str)
    assert archive.read(info) == archive.read(names[0].encode())


def test_extractall_rejects_existing_without_overwrite(tmp_path):
    builder = rars.RarBuilder(level=0)
    builder.add_bytes(b"payload", "hello.txt")
    archive = rars.RarFile(builder.to_bytes())

    archive.extractall(tmp_path)
    with pytest.raises(OSError):
        archive.extractall(tmp_path)
    archive.extractall(tmp_path, overwrite=True)
    assert (tmp_path / "hello.txt").read_bytes() == b"payload"


def test_builder_creates_archive_and_rewrite_model():
    builder = rars.RarBuilder(version="rar50", level=0)
    builder.add_bytes(b"one", "one.txt")
    builder.add_bytes(b"two", "two.txt")

    archive = rars.RarFile(builder.to_bytes())
    rewritten = rars.RarBuilder.from_archive(archive)
    rewritten.remove("one.txt")
    rewritten.rename("two.txt", "renamed.txt")
    rewritten.add_bytes(b"three", "three.txt")

    output = rars.RarFile(rewritten.to_bytes())
    assert output.namelist() == ["renamed.txt", "three.txt"]
    assert output.read("renamed.txt") == b"two"


@pytest.mark.parametrize("encrypted", [False, True])
def test_from_archive_explicit_conversion_contract(encrypted):
    # Explicit conversion retains the old settings, including removing encryption.
    password = "rewrite secret" if encrypted else None
    builder = rars.RarBuilder(
        version="rar29", level=0, password=password, comment=b"keep this comment"
    )
    members = [("second.txt", b"second payload"), ("first.txt", b"first payload")]
    for name, data in members:
        builder.add_bytes(data, name)
    source = rars.RarFile(builder.to_bytes(), password=password)
    assert source.family == "rar15_40"
    assert source.needs_password == encrypted

    output = rars.RarFile(rars.RarBuilder.from_archive(source, preserve=False).to_bytes())

    assert output.family == "rar50_plus"
    assert not output.needs_password
    assert output.comment == b"keep this comment"
    assert output.namelist() == [name for name, _ in members]
    for name, data in members:
        assert output.read(name) == data
    output.testrar()


@pytest.mark.parametrize("format", ["rar14", "rar15", "rar29", "rar50", "rar70"])
@pytest.mark.parametrize("mode", [None, 0, 0o640, 0o755, 0o6750])
def test_from_archive_interprets_permissions_using_source_host(format, mode):
    builder = rars.RarBuilder(version=format, level=0)
    builder.add_bytes(b"permissions payload", "file.txt", mode=mode)
    source = rars.RarFile(builder.to_bytes())
    output = rars.RarFile(rars.RarBuilder.from_archive(source, preserve=False).to_bytes())
    info = output.getinfo("file.txt")

    # RAR 1.4/1.5 writers deliberately emit DOS metadata even for Unix input.
    if mode is None or format in ("rar14", "rar15"):
        assert info.host_os == 0
        assert info.file_attr_kind == rars.AttributeKind.DOS
        assert info.file_attr == 0x20
    else:
        assert info.host_os == 1
        assert info.file_attr_kind == rars.AttributeKind.UNIX
        assert info.file_attr == 0o100000 | mode
    assert output.read("file.txt") == b"permissions payload"


@pytest.mark.skipif(os.name != "posix" or not shutil.which("unrar"), reason="requires POSIX and unrar")
@pytest.mark.parametrize("format", ["rar29", "rar50"])
@pytest.mark.parametrize("mode", [None, 0o640])
def test_from_archive_permissions_match_reference_extraction(tmp_path, format, mode):
    control = tmp_path / "control"
    control.write_bytes(b"control")
    expected_mode = control.stat().st_mode & 0o777 if mode is None else mode
    builder = rars.RarBuilder(version=format, level=0)
    builder.add_bytes(b"permissions payload", "file.txt", mode=mode)
    source = rars.RarFile(builder.to_bytes())
    archive_path = tmp_path / "rewritten.rar"
    rars.RarBuilder.from_archive(source, preserve=False).write(archive_path)
    output = tmp_path / "output"
    output.mkdir()

    subprocess.run(
        ["unrar", "x", "-idq", "-o+", str(archive_path), str(output) + "/"],
        check=True, capture_output=True,
    )

    extracted = output / "file.txt"
    assert extracted.stat().st_mode & 0o777 == expected_mode
    assert extracted.read_bytes() == b"permissions payload"


@pytest.mark.parametrize("format", ["rar50", "rar70"])
@pytest.mark.parametrize("mtime", [None, 0, 1_700_000_002, 0xFFFFFFFF])
def test_from_archive_retains_rar5_modification_time(format, mtime):
    source = rars.RarBuilder(version=format, level=0)
    source.add_bytes(b"timestamp payload", "file.txt", mtime=mtime, mode=0o640)
    rewritten = rars.RarBuilder.from_archive(rars.RarFile(source.to_bytes()))
    rewritten.rename("file.txt", "renamed.txt")

    expected = rars.RarBuilder()
    expected.add_bytes(b"timestamp payload", "renamed.txt", mtime=mtime, mode=0o640)
    # Compare headers too: absence and an explicit epoch must remain distinct
    # in the written archive, including after a rename.
    assert rewritten.to_bytes() == expected.to_bytes()


@pytest.mark.skipif(os.name != "posix" or not shutil.which("unrar"), reason="requires POSIX and unrar")
def test_from_archive_retains_fixture_htime_with_reference_extractor(tmp_path):
    rewritten = tmp_path / "rewritten.rar"
    rars.RarBuilder.from_archive(RAR50_STORED, preserve=False).write(rewritten)
    times = []
    for index, archive in enumerate((RAR50_STORED, rewritten)):
        output = tmp_path / str(index)
        output.mkdir()
        subprocess.run(
            ["unrar", "x", "-idq", "-o+", str(archive), str(output) + "/"],
            check=True, capture_output=True,
        )
        extracted = output / "hello.txt"
        times.append(extracted.stat().st_mtime_ns)
        assert extracted.read_bytes() == rars.RarFile(RAR50_STORED).read("hello.txt")
    assert times[0] == times[1]


def test_builder_reports_compression_progress():
    builder = rars.RarBuilder(version="rar70", level=3, solid=True)
    builder.add_bytes(b"progress payload " * 8192, "payload.txt")
    events = []

    data = builder.to_bytes(progress=events.append)

    assert data
    assert events
    compression = [event for event in events if event.phase == "compressing"]
    assert compression
    assert compression[-1].completed == compression[-1].total
    assert compression[-1].percentage == 100.0
    assert all(left.completed <= right.completed for left, right in zip(compression, compression[1:]))


@pytest.mark.parametrize("version", ["rar14", "rar29", "rar50"])
@pytest.mark.parametrize("level", [0, 3])
@pytest.mark.parametrize("volume_size", [None, 20_000])
def test_writing_progress_counts_every_byte_once(tmp_path, version, level, volume_size):
    builder = rars.RarBuilder(version=version, level=level, volume_size=volume_size)
    builder.add_bytes(b"".join(b"%d," % (at * at) for at in range(40_000)), "PAYLOAD")
    events = []

    parts = builder.write(tmp_path / "out.rar", progress=events.append)

    writing = [event for event in events if event.phase == "writing"]
    completed = [event.completed for event in writing]
    assert completed == sorted(completed)
    assert all(event.total is None or event.completed <= event.total for event in writing)
    if volume_size is None:
        assert completed[-1] == writing[-1].total == (tmp_path / "out.rar").stat().st_size
        assert {event.volume_index for event in writing} == {None}
    else:
        assert len(parts) > 2
        assert {event.volume_index for event in writing} - {None} == set(range(len(parts)))
        if level:
            assert completed[-1] == sum(part.stat().st_size for part in parts)


def test_builder_progress_exception_cancels_and_is_reraised():
    builder = rars.RarBuilder(version="rar50", level=3)
    builder.add_bytes(b"cancel me " * 8192, "payload.txt")

    class StopCompression(Exception):
        pass

    def stop(_event):
        raise StopCompression("stop now")

    with pytest.raises(StopCompression, match="stop now"):
        builder.to_bytes(progress=stop)


def test_builder_writes_and_extracts_volumes(tmp_path):
    builder = rars.RarBuilder(version="rar50", level=0, volume_size=512)
    builder.add_bytes(b"0123456789" * 200, "large.txt")
    paths = builder.write(tmp_path / "archive.part01.rar")

    assert len(paths) > 1
    out_dir = tmp_path / "out"
    with rars.RarFile(paths[0]) as archive:
        archive.testrar(volumes=paths[1:])
        archive.extractall(out_dir, volumes=paths[1:])
    assert (out_dir / "large.txt").read_bytes() == b"0123456789" * 200


def test_rar29_writes_a_comment_in_an_encrypted_volume_set(tmp_path):
    payload = bytes((index * 7919) % 251 for index in range(20 * 1024))
    builder = rars.RarBuilder(
        version="rar29",
        level=0,
        password="hunter2",
        encrypt_headers=True,
        comment=b"volume note",
        volume_size=4096,
    )
    builder.add_bytes(payload, "big.bin")
    paths = builder.write(tmp_path / "archive.rar")

    assert len(paths) > 1
    with rars.RarFile(paths[0], password="hunter2") as archive:
        assert archive.comment == b"volume note"
        assert archive.read("big.bin", volumes=paths[1:]) == payload


def test_builder_writes_volumes_from_added_paths(tmp_path):
    source = tmp_path / "large.txt"
    source.write_bytes(b"0123456789" * 200)

    builder = rars.RarBuilder(version="rar50", level=0, volume_size=512)
    builder.add(source)
    paths = builder.write(tmp_path / "archive.part01.rar")

    assert len(paths) > 1
    out_dir = tmp_path / "out"
    with rars.RarFile(paths[0]) as archive:
        archive.testrar(volumes=paths[1:])
        archive.extractall(out_dir, volumes=paths[1:])
    assert (out_dir / "large.txt").read_bytes() == b"0123456789" * 200


def test_password_errors_are_typed():
    with pytest.raises(rars.PasswordRequired):
        rars.RarFile(RAR50_PASSWORD).testrar()

    archive = rars.RarFile(RAR50_PASSWORD, password="password")
    archive.testrar()


def test_repair_reports_repaired_data(tmp_path):
    payload = bytes((index * 7 + (index >> 5)) & 0xFF for index in range(200_000))
    builder = rars.RarBuilder(version="rar50", level=0, recovery_percent=10)
    builder.add_bytes(payload, "payload.bin")
    archive_path = tmp_path / "recovery.rar"
    builder.write(archive_path)
    damaged = bytearray(archive_path.read_bytes())
    midpoint = len(damaged) // 2
    for index in range(midpoint, midpoint + 64):
        damaged[index] ^= 0xFF

    result = rars.repair(damaged)

    assert result.report.changed
    assert result.report.data_repaired
    assert result.report.expected_recovery_shards >= 1
    assert rars.RarFile(result.data).read("payload.bin") == payload


@pytest.mark.parametrize(
    "kwargs",
    [
        {"solid": True},
        {"comment": "a streamed comment"},
        {"recovery_percent": 5},
        {"password": "secret", "encrypt_headers": True},
        {"solid": True, "password": "secret", "encrypt_headers": True, "recovery_percent": 5},
        {"blake2sp": True},
        {"blake2sp": True, "password": "secret"},
    ],
)
def test_builder_writes_every_supported_feature_combination(tmp_path, kwargs):
    archive_path = tmp_path / "archive.rar"
    builder = rars.RarBuilder(version="rar50", **kwargs)
    builder.add_bytes(b"streamed payload\n" * 500, "a.txt")
    builder.add_bytes(b"second payload\n" * 500, "b.txt")
    builder.write(archive_path)

    password = kwargs.get("password")
    archive = rars.RarFile(archive_path, password=password)
    archive.testrar()
    assert sorted(info.filename for info in archive.infolist()) == ["a.txt", "b.txt"]
    assert archive.read("a.txt") == b"streamed payload\n" * 500


@pytest.mark.parametrize("format", ["rar29", "rar50"])
def test_file_attr_kind_reads_the_host_number_for_its_family(format):
    builder = rars.RarBuilder(version=format, level=0)
    builder.add_bytes(b"x", "unix", mode=0o644)
    builder.add_bytes(b"x", "dos")
    infos = {info.filename: info for info in rars.RarFile(builder.to_bytes())}
    assert infos["unix"].file_attr_kind == rars.AttributeKind.UNIX
    assert infos["unix"].host_os == (3 if format == "rar29" else 1)
    assert infos["dos"].file_attr_kind == rars.AttributeKind.DOS


@pytest.mark.parametrize("format", ["rar14", "rar29", "rar50"])
@pytest.mark.parametrize("level", [0, 3])
def test_member_info_tells_links_and_stored_data(format, level):
    builder = rars.RarBuilder(version=format, level=level)
    builder.add_bytes(b"x" * 1000, "file")
    if format != "rar14":
        builder.add_unix_symlink("link", "file")
    archive = rars.RarFile(builder.to_bytes())
    file, *links = archive.infolist()
    assert file.is_stored is (level == 0)
    assert file.is_link is False
    assert [info.is_link for info in links] == [True] * (format != "rar14")
    assert [archive.readlink(info) for info in links] == [b"file"] * len(links)


def test_writers_refuse_an_existing_file_unless_told_to_overwrite(tmp_path):
    builder = rars.RarBuilder(level=0)
    builder.add_bytes(b"payload", "file")
    path = tmp_path / "archive.rar"
    path.write_bytes(b"precious")
    with pytest.raises(FileExistsError, match="overwrite=True"):
        builder.write(path)
    assert path.read_bytes() == b"precious"
    builder.write(path, overwrite=True)
    assert rars.RarFile(path).read("file") == b"payload"
    with pytest.raises(FileExistsError):
        rars.repair(path.read_bytes(), output=path)

    volumes = rars.RarBuilder(level=0, volume_size=4096)
    volumes.add_bytes(os.urandom(20_000), "big")
    first = tmp_path / "set.part1.rar"
    paths = volumes.write(first)
    paths[-1].write_bytes(b"precious")
    for part in paths[:-1]:
        part.unlink()
    with pytest.raises(FileExistsError, match=paths[-1].name):
        volumes.write(first)
    assert [path.name for path in tmp_path.iterdir() if path.name.startswith("set.")] == [paths[-1].name]
    assert volumes.write(first, overwrite=True) == paths
