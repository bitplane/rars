"""Any volume's path opens the whole set."""
from pathlib import Path
import random
import shutil

import pytest
import rars


FIXTURES = Path(__file__).resolve().parents[2] / "crates/rars/tests/fixtures"
LARGE = random.Random(22).randbytes(14_000)


def write_set(tmp_path, format="rar50", first="set.part01.rar", **options):
    builder = rars.RarBuilder(version=format, level=0, volume_size=4096, **options)
    builder.add_bytes(LARGE, "large.bin")
    paths = builder.write(tmp_path / first)
    assert len(paths) == 4
    return paths


@pytest.mark.parametrize(
    "format, first",
    [
        ("rar13", "set.rar"),
        ("rar15", "set.rar"),
        ("rar20", "set.rar"),
        ("rar29", "set.rar"),
        # Followed by set.part01.r00.
        ("rar29", "set.part01.rar"),
        ("rar15", "set.part02.rar"),
        ("rar50", "set.part01.rar"),
    ],
)
def test_every_volume_opens_the_whole_set(tmp_path, format, first):
    paths = write_set(tmp_path, format, first)
    # A split zip's, and another set.
    for name in ["set.z01", "set.zip", "other.part01.rar", "other.r00"]:
        (tmp_path / name).write_bytes(b"other")
    for path in paths:
        with rars.RarFile(path) as archive:
            assert archive.volume_paths() == paths
            assert archive.namelist() == ["large.bin"]
            assert archive.read("large.bin") == LARGE


@pytest.mark.parametrize(
    "first, later",
    [
        ("rar50/multivol.part1.rar", "rar50/multivol.part3.rar"),
        ("rar15_40/rar300/stored_multivol_rar300.rar", "rar15_40/rar300/stored_multivol_rar300.r01"),
        (
            "rar15_40/rar300/multivol_newnaming_rar300.part01.rar",
            "rar15_40/rar300/multivol_newnaming_rar300.part02.rar",
        ),
        ("rar15_40/rar154/random.rar", "rar15_40/rar154/random.r01"),
        ("rar13/MULTIVOL.RAR", "rar13/MULTIVOL.R02"),
    ],
)
def test_a_later_winrar_volume_opens_the_whole_set(first, later):
    with rars.RarFile(FIXTURES / first) as expected, rars.RarFile(FIXTURES / later) as archive:
        assert archive.volume_paths() == expected.volume_paths()
        [name] = archive.namelist()
        assert archive.read(name) == expected.read(name)


def test_volumes_renamed_to_plain_numbers_open_the_whole_set(tmp_path):
    paths = [
        path.rename(tmp_path / f"x_{number}.rar")
        for number, path in enumerate(write_set(tmp_path), start=1)
    ]
    for path in paths:
        with rars.RarFile(path) as archive:
            assert archive.volume_paths() == paths
            assert archive.read("large.bin") == LARGE
    paths[0].write_bytes(b"not an archive")
    with pytest.raises(rars.NotRarFile, match=paths[0].name) as raised:
        rars.RarFile(paths[1])
    assert raised.value.path == paths[0]


def test_a_self_extracting_first_volume_is_found(tmp_path):
    paths = write_set(tmp_path)
    first = tmp_path / "set.part01.exe"
    first.write_bytes(b"MZ" + bytes(4096) + paths[0].read_bytes())
    paths[0].unlink()
    with rars.RarFile(paths[2]) as archive:
        assert archive.volume_paths() == [first, *paths[1:]]
        assert archive.read("large.bin") == LARGE


def test_only_this_opens_just_the_volume_given(tmp_path):
    paths = write_set(tmp_path)
    with rars.RarFile(paths[2], start="only_this") as archive:
        assert archive.volume_index == 2
        [member] = archive.infolist()
        assert member.is_split_before and member.is_split_after


SPLIT = {"a.bin": 5000, "b.bin": 9000, "c.txt": 700, "d.bin": 5000}


def write_split(directory, version, solid=False):
    members = {name: random.Random(name).randbytes(size) for name, size in SPLIT.items()}
    builder = rars.RarBuilder(version=version, level=0, solid=solid, volume_size=4096)
    for name, data in members.items():
        builder.add_bytes(data, name)
    return builder.write(directory / "set.rar"), members


@pytest.mark.parametrize("version", ["rar15", "rar20", "rar29", "rar50"])
@pytest.mark.parametrize("earlier", ["there", "gone"])
def test_here_reads_from_the_volume_given_on(tmp_path, version, earlier):
    paths, members = write_split(tmp_path, version)
    if earlier == "gone":
        paths[0].unlink()
    # a.bin goes on into the second volume, and b.bin starts there.
    names = ["b.bin", "c.txt", "d.bin"]
    for source, volumes in [
        (paths[1], None),
        (paths[1], paths[2:]),
        (paths[1].read_bytes(), [path.read_bytes() for path in paths[2:]]),
    ]:
        with rars.RarFile(source, start="here", volumes=volumes) as archive:
            assert archive.start is rars.VolumeStart.HERE
            assert archive.namelist() == names
            [cut] = archive.incomplete_members
            assert (cut.filename, cut.volume_index, cut.missing) == ("a.bin", 0, "start")
            assert archive.read_many(names) == [members[name] for name in names]
            assert [archive.read(name) for name in names] == [members[name] for name in names]
            archive.testrar()
            out = tmp_path / f"out{names.index('b.bin')}{volumes is None}{type(source).__name__}"
            assert sorted(path.name for path in archive.extractall(out)) == names
            with pytest.raises(KeyError):
                archive.read("a.bin")
    with rars.RarFile(paths[1].read_bytes(), start="here") as archive:
        archive.testrar(volumes=iter(paths[2:]))
        out = tmp_path / "arriving"
        written = archive.extractall(out, volumes=iter(paths[2:]))
        assert {path.name: path.read_bytes() for path in written} == {n: members[n] for n in names}


def test_here_leaves_out_a_member_that_spans_whole_volumes(tmp_path):
    builder = rars.RarBuilder(version="rar50", level=0, volume_size=4096)
    builder.add_bytes(LARGE, "large.bin")
    builder.add_bytes(b"tail", "tail.txt")
    paths = builder.write(tmp_path / "set.rar")
    with rars.RarFile(paths[1], start="here") as archive:
        assert archive.namelist() == ["tail.txt"]
        assert archive.read("tail.txt") == b"tail"
        assert [cut.missing for cut in archive.incomplete_members] == ["start"]
        archive.testrar()
        rewritten = rars.RarBuilder.from_archive(archive, preserve=False).to_bytes()
    assert rars.RarFile(rewritten).namelist() == ["tail.txt"]
    with rars.RarFile(paths[1].read_bytes(), start="here") as archive:
        assert archive.namelist() == []
        assert [cut.missing for cut in archive.incomplete_members] == ["both"]
        assert [path.name for path in archive.extractall(tmp_path / "out", volumes=paths[2:])] == ["tail.txt"]
    with rars.RarFile(paths[0], start="here") as archive:
        assert archive.namelist() == ["large.bin", "tail.txt"]
        assert archive.incomplete_members == []


def test_here_cannot_decode_a_solid_set_without_its_start(tmp_path):
    paths, _ = write_split(tmp_path, "rar50", solid=True)
    with rars.RarFile(paths[1], start="here") as archive:
        for call in [
            lambda: archive.read("c.txt"),
            archive.testrar,
            lambda: rars.RarBuilder.from_archive(archive, preserve=False),
        ]:
            with pytest.raises(rars.MissingVolume, match="solid"):
                call()


@pytest.mark.parametrize("version", ["rar15", "rar20", "rar29", "rar50"])
def test_here_needs_the_volumes_the_member_left_out_goes_on_into(tmp_path, version):
    builder = rars.RarBuilder(version=version, level=0, volume_size=4096)
    builder.add_bytes(LARGE, "large.bin")
    builder.add_bytes(b"tail" * 1500, "tail.txt")
    paths = builder.write(tmp_path / "set.rar")
    paths[3].unlink()
    archive = rars.RarFile(paths[1], start="here")
    assert not archive.closed
    assert archive.namelist() == []
    left_out = [(member.filename, member.missing) for member in archive.incomplete_members]
    assert left_out == [("large.bin", rars.MissingPart.BOTH)]
    assert archive.missing_volume == 2
    for call in [
        archive.testrar,
        lambda: archive.extractall(tmp_path / "out"),
        lambda: rars.RarBuilder.from_archive(archive, preserve=False),
    ]:
        with pytest.raises(rars.MissingVolume) as raised:
            call()
        assert (raised.value.volume_index, raised.value.path) == (2, paths[3])
    archive.close()
    with pytest.raises(ValueError, match="closed"):
        archive.incomplete_members


def test_rewriting_a_set_that_lost_its_start_says_so(tmp_path):
    paths, _ = write_split(tmp_path, "rar50")
    paths[0].unlink()
    with rars.RarFile(paths[1]) as archive:
        with pytest.raises(rars.MissingVolume, match="a.bin"):
            rars.RarBuilder.from_archive(archive, preserve=False)


def test_here_names_its_volumes_from_the_one_given(tmp_path):
    paths, _ = write_split(tmp_path, "rar50")
    with rars.RarFile(paths[1], start="here") as archive:
        assert archive.volume_paths() == paths[1:]


def test_set_lists_a_member_that_began_before_the_volumes_given(tmp_path):
    paths, _ = write_split(tmp_path, "rar50")
    with rars.RarFile(paths[1], volumes=paths[2:]) as archive:
        assert archive.start is rars.VolumeStart.SET
        assert archive.namelist() == list(SPLIT)
        assert archive.incomplete_members == []
        with pytest.raises(rars.MissingVolume):
            archive.read("a.bin")


@pytest.mark.parametrize("start", ["first", "", "SET", "onlyThis"])
def test_an_unknown_start_is_refused(tmp_path, start):
    with pytest.raises(ValueError, match="only_this"):
        rars.RarFile(FIXTURES / "rar50/stored.rar", start=start)
    for wrong in [True, None, 1]:
        with pytest.raises(TypeError, match="only_this"):
            rars.RarFile(FIXTURES / "rar50/stored.rar", start=wrong)


@pytest.mark.parametrize("missing", [0, 1])
@pytest.mark.parametrize("salvage", [False, True])
def test_a_volume_cut_off_from_the_first_is_opened_alone(tmp_path, missing, salvage):
    paths = write_set(tmp_path)
    paths[missing].unlink()
    with rars.RarFile(paths[2], salvage=salvage) as archive:
        assert archive.volume_index == 2


def test_volumes_given_follow_the_volume_given(tmp_path):
    paths = write_set(tmp_path)
    with rars.RarFile(paths[2], volumes=paths[3:]) as archive:
        assert archive.volume_index == 2


def test_an_unrelated_file_with_the_first_volumes_name_is_left_alone(tmp_path):
    paths = write_set(tmp_path)
    shutil.copy(FIXTURES / "rar50/stored.rar", paths[0])
    with rars.RarFile(paths[1]) as archive:
        assert archive.volume_index == 1


def test_a_first_volume_that_cannot_be_read_is_named(tmp_path):
    paths = write_set(tmp_path)
    paths[0].write_bytes(b"not an archive")
    with pytest.raises(rars.NotRarFile, match=paths[0].name) as raised:
        rars.RarFile(paths[1])
    assert raised.value.path == paths[0]


def test_encrypted_headers_go_back_with_the_same_password(tmp_path):
    paths = write_set(tmp_path, password="right", encrypt_headers=True)
    with rars.RarFile(paths[-1], password="right") as archive:
        assert archive.read("large.bin") == LARGE
    check = rars.check_password(paths[-1], ["wrong", "right"])
    assert check.archive.read("large.bin") == LARGE


def test_a_later_volume_rewrites_the_whole_set(tmp_path):
    paths = write_set(tmp_path)
    rewrite = rars.RarBuilder.from_archive(paths[1], preserve=False)
    assert rars.RarFile(rewrite.to_bytes()).read("large.bin") == LARGE


@pytest.mark.parametrize("format, first", [("rar29", "set.rar"), ("rar50", "set.part1.rar")])
def test_a_set_whose_start_is_missing_reads_on_from_the_volume_given(tmp_path, format, first):
    builder = rars.RarBuilder(version=format, level=0, volume_size=4096)
    members = {"cut.bin": LARGE[:6000], "whole.bin": LARGE[6000:12_000], "last.bin": b"last"}
    for name, data in members.items():
        builder.add_bytes(data, name)
    paths = builder.write(tmp_path / first)
    paths[0].unlink()
    with rars.RarFile(paths[1]) as archive:
        assert archive.namelist() == list(members)
        assert archive.read("whole.bin") == members["whole.bin"]
        assert archive.read("last.bin") == b"last"
        # The volume missing is before the ones that have a number or a name here.
        for read in [lambda: archive.read("cut.bin"), archive.testrar]:
            with pytest.raises(rars.MissingVolume, match="cut.bin") as raised:
                read()
            assert raised.value.volume_index is None
            assert raised.value.path is None
        failed = []
        written = archive.extractall(tmp_path / "out", on_member_error=failed.append)
    assert [path.name for path in written] == ["whole.bin", "last.bin"]
    assert [(type(error), error.member) for error in failed] == [(rars.MissingVolume, "cut.bin")]


def test_a_solid_set_whose_start_is_missing_says_so(tmp_path):
    builder = rars.RarBuilder(solid=True, volume_size=4096)
    for name in ["a.bin", "b.bin"]:
        builder.add_bytes(LARGE[:6000], name)
    paths = builder.write(tmp_path / "set.part1.rar")
    paths[0].unlink()
    with rars.RarFile(paths[1]) as archive:
        with pytest.raises(rars.MissingVolume, match="solid") as raised:
            archive.testrar()
    assert raised.value.volume_index is None
