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


def test_a_self_extracting_first_volume_is_found(tmp_path):
    paths = write_set(tmp_path)
    first = tmp_path / "set.part01.exe"
    first.write_bytes(b"MZ" + bytes(4096) + paths[0].read_bytes())
    paths[0].unlink()
    with rars.RarFile(paths[2]) as archive:
        assert archive.volume_paths() == [first, *paths[1:]]
        assert archive.read("large.bin") == LARGE


def test_first_volume_only_opens_just_the_volume_given(tmp_path):
    paths = write_set(tmp_path)
    with rars.RarFile(paths[2], first_volume_only=True) as archive:
        assert archive.volume_index == 2
        [member] = archive.infolist()
        assert member.is_split_before and member.is_split_after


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
