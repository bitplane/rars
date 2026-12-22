import io
from pathlib import Path

import pytest
import rars

FIXTURES = Path(__file__).resolve().parents[2] / "crates/rars/tests/fixtures"
INTACT = rars.VolumeRepairState.INTACT
REBUILT = rars.VolumeRepairState.REBUILT
UNCHECKED = rars.VolumeRepairState.UNCHECKED

SETS = {
    "rar 5": ("rar50/multivol_rev", 5, "part1", INTACT),
    "rar 4": ("rar15_40/rar300/rev_newstyle", 4, "part1", INTACT),
    "rar 3 old style": ("rar15_40/rar300/rev_oldstyle", 4, "part4_2_1", UNCHECKED),
}


@pytest.fixture(params=SETS)
def missing_part2(request):
    """The files of a set without its second volume, and the set as it should be."""
    prefix, total, rev, state = SETS[request.param]
    volumes = [FIXTURES / f"{prefix}.part{part}.rar" for part in range(1, total + 1)]
    expected = [(path.name, state, path.read_bytes()) for path in volumes]
    expected[1] = (expected[1][0], REBUILT, expected[1][2])
    return [FIXTURES / f"{prefix}.{rev}.rev", *volumes[:1], *volumes[2:]], expected


def test_rebuilds_a_missing_volume(missing_part2):
    given, expected = missing_part2
    result = rars.repair_volumes(given)
    assert result.damaged_recovery == []
    repaired = result.volumes
    assert [(volume.name, volume.state, volume.data) for volume in repaired] == expected
    assert type(repaired[1].state) is rars.VolumeRepairState
    assert repr(repaired[1]) == f"RepairedVolume(name=\"{expected[1][0]}\", state=\"rebuilt\")"


def test_file_objects_go_by_their_names(missing_part2):
    given, expected = missing_part2
    files = [path.open("rb") for path in given]
    try:
        repaired = rars.repair_volumes(iter(files)).volumes
    finally:
        for file in files:
            file.close()
    assert [(volume.name, volume.state, volume.data) for volume in repaired] == expected


def test_bytes_go_by_their_content(missing_part2):
    given, expected = missing_part2
    data = [path.read_bytes() for path in given]
    if expected[0][1] is UNCHECKED:
        # Only its name describes an old-style recovery volume.
        with pytest.raises(ValueError, match=r"\.rev"):
            rars.repair_volumes(data)
        return
    for sources in (data, map(io.BytesIO, data)):
        repaired = rars.repair_volumes(sources).volumes
        assert [volume.data for volume in repaired] == [volume[2] for volume in expected]
        assert [volume.name for volume in repaired][:2] == ["repaired.part1.rar", "repaired.part2.rar"]


def test_output_is_written_and_replaced_only_when_asked(tmp_path, missing_part2):
    given, expected = missing_part2
    output = tmp_path / "new" / "output"
    written = rars.repair_volumes(given, output=output).volumes
    assert [(volume.name, volume.state, volume.data) for volume in written] == [
        (name, state, None) for name, state, _ in expected
    ]
    for name, _, data in expected:
        assert (output / name).read_bytes() == data
        (output / name).unlink()

    last = output / expected[-1][0]
    last.write_bytes(b"precious")
    with pytest.raises(FileExistsError, match="overwrite=True"):
        rars.repair_volumes(given, output=output)
    assert [path.name for path in output.iterdir()] == [last.name]
    assert last.read_bytes() == b"precious"
    rars.repair_volumes(given, output=output, overwrite=True)
    assert sorted(path.name for path in output.iterdir()) == [name for name, _, _ in expected]
    assert last.read_bytes() == expected[-1][2]


def test_overwrite_removes_the_rest_of_a_longer_set(tmp_path):
    prefix, total, rev, _ = SETS["rar 5"]
    given = [FIXTURES / f"{prefix}.{rev}.rev"]
    given += [FIXTURES / f"{prefix}.part{part}.rar" for part in range(1, total)]
    builder = rars.RarBuilder(version="rar50", level=0, volume_size=1024)
    builder.add_bytes(b"x" * 1024 * (total + 2), "member")
    for path in builder.write(tmp_path / "multivol_rev.part1.rar"):
        path = Path(path)
        path.rename(path.with_name(path.name.replace("part0", "part")))
    before = sorted(path.name for path in tmp_path.iterdir())
    assert len(before) > total
    with pytest.raises(FileExistsError):
        rars.repair_volumes(given, output=tmp_path)
    assert sorted(path.name for path in tmp_path.iterdir()) == before
    rars.repair_volumes(given, output=tmp_path, overwrite=True)
    assert sorted(path.name for path in tmp_path.iterdir()) == [
        f"multivol_rev.part{part}.rar" for part in range(1, total + 1)
    ]


@pytest.mark.parametrize("parts", ["PART1 PART3 PART4 PART5", "part1 PART3 part4 PART5"])
def test_a_set_in_any_case_is_repaired_in_place(tmp_path, parts):
    prefix, total, rev, _ = SETS["rar 5"]
    given = [tmp_path / "SET.PART1.REV"]
    given[0].write_bytes((FIXTURES / f"{prefix}.{rev}.rev").read_bytes())
    for part in parts.split():
        given.append(tmp_path / f"SET.{part}.rar")
        given[-1].write_bytes((FIXTURES / f"{prefix}.{part.lower()}.rar").read_bytes())
    rars.repair_volumes(given, output=tmp_path, overwrite=True)
    given[0].unlink()
    tag = parts[:4]
    expected = [f"SET.{tag}{part}.rar" for part in range(1, total + 1)]
    names = sorted(path.name for path in tmp_path.iterdir())
    if (tmp_path / expected[0].lower()).exists():
        # The file system ignores case, and may keep the old one.
        assert sorted(name.lower() for name in names) == [name.lower() for name in expected]
    else:
        assert names == expected
    for part, name in enumerate(expected, 1):
        assert (tmp_path / name).read_bytes() == (FIXTURES / f"{prefix}.part{part}.rar").read_bytes()


@pytest.mark.parametrize("missing_part2", ["rar 5", "rar 4"], indirect=True)
@pytest.mark.parametrize("damage", ["flipped", "wrecked"])
def test_a_damaged_recovery_volume_is_left_out(tmp_path, missing_part2, damage):
    given, expected = missing_part2
    data = given[0].read_bytes()
    bad = tmp_path / "bad.rev"
    if damage == "wrecked":
        bad.write_bytes(bytes(len(data)))
    else:
        bad.write_bytes(data[:-100] + bytes([data[-100] ^ 1]) + data[-99:])
    result = rars.repair_volumes([given[0], bad, *given[1:]])
    assert result.damaged_recovery == [1]
    assert [volume.data for volume in result.volumes] == [volume[2] for volume in expected]
    with pytest.raises(rars.BadRarFile, match="bad.rev"):
        rars.repair_volumes([given[0], bad, *given[2:]])


def test_failures_write_nothing_and_name_the_file(tmp_path, missing_part2):
    given, _ = missing_part2
    output = tmp_path / "output"
    with pytest.raises(rars.Error):
        rars.repair_volumes(given[:2], output=output)
    with pytest.raises(ValueError, match=r"\.rev"):
        rars.repair_volumes(given[1:], output=output)
    bad = tmp_path / "bad.rev"
    bad.write_bytes(b"not a recovery volume")
    with pytest.raises(rars.BadRarFile, match="bad.rev"):
        rars.repair_volumes([bad], output=output)
    with pytest.raises(FileNotFoundError):
        rars.repair_volumes([tmp_path / "missing.rev"], output=output)
    token = rars.CancellationToken()
    token.cancel()
    with pytest.raises(rars.Cancelled):
        rars.repair_volumes(given, output=output, cancellation=token)
    assert not output.exists()


@pytest.mark.parametrize("sources", ["set.rev", b"Rar!", io.BytesIO(b"Rar!"), Path("set.rev")])
def test_one_file_is_not_a_set(sources):
    with pytest.raises(TypeError):
        rars.repair_volumes(sources)
