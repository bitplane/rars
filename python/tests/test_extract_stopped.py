import random

import pytest
import rars


THREADS = [1, 2, 8]
MEMBERS = {f"m{index}.bin": random.Random(index).randbytes(40_000) for index in range(5)}


def on_disk(directory):
    return sorted(directory.rglob("*"))


def volume_set(tmp_path):
    builder = rars.RarBuilder(version="rar50", level=0, volume_size=8192)
    builder.add_directory("d")
    builder.add_bytes(b"\1" * 1000, "d/a.bin")
    builder.add_bytes(b"\2" * 1000, "b.bin")
    builder.add_bytes(b"\3" * 20_000, "big.bin")
    builder.add_bytes(b"\4" * 1000, "z.bin")
    (tmp_path / "set").mkdir(parents=True)
    return builder.write(tmp_path / "set" / "s.part01.rar")


def cancelled_at_second_volume(tmp_path, out, **kwargs):
    paths = volume_set(tmp_path)
    token = rars.CancellationToken()

    def arriving():
        token.cancel()
        yield from paths[1:]

    with rars.RarFile(paths[0]) as archive, pytest.raises(rars.Cancelled) as raised:
        archive.extractall(out, volumes=arriving(), cancellation=token, **kwargs)
    return raised.value.written


@pytest.mark.parametrize("threads", THREADS)
@pytest.mark.parametrize("in_place", [False, True])
@pytest.mark.parametrize("flatten", [False, True])
def test_cancelling_partway_through_a_set_lists_what_it_kept(tmp_path, threads, in_place, flatten):
    out = tmp_path / "out"
    written = cancelled_at_second_volume(
        tmp_path, out, in_place=in_place, flatten=flatten,
        options=rars.ReadOptions(threads=threads),
    )
    assert sorted(written) == on_disk(out)
    names = {path.name for path in written}
    assert {"a.bin", "b.bin"} <= names
    assert "z.bin" not in names


@pytest.mark.parametrize("threads", THREADS)
def test_a_member_cut_off_in_place_is_removed_as_a_staged_one_is(tmp_path, threads):
    staged = cancelled_at_second_volume(
        tmp_path / "a", tmp_path / "staged", options=rars.ReadOptions(threads=threads))
    in_place = cancelled_at_second_volume(
        tmp_path / "b", tmp_path / "in_place", in_place=True,
        options=rars.ReadOptions(threads=threads),
    )
    assert "big.bin" not in {path.name for path in staged}
    assert "big.bin" not in {path.name for path in in_place}
    assert sorted(in_place) == on_disk(tmp_path / "in_place")


@pytest.mark.parametrize("threads", THREADS)
@pytest.mark.parametrize("in_place", [False, True])
def test_a_member_cut_off_by_a_missing_volume_is_removed(tmp_path, threads, in_place):
    paths = volume_set(tmp_path)
    paths[-1].unlink()
    out = tmp_path / "out"
    with rars.RarFile(paths[0]) as archive, pytest.raises(rars.MissingVolume) as raised:
        archive.extractall(out, in_place=in_place, options=rars.ReadOptions(threads=threads))
    written = raised.value.written
    assert "big.bin" not in {path.name for path in on_disk(out)}
    assert sorted(written) == on_disk(out)


def corrupted():
    builder = rars.RarBuilder(version="rar50", level=0)
    builder.add_directory("dir")
    for name, data in MEMBERS.items():
        builder.add_bytes(data, f"dir/{name}")
    data = bytearray(builder.to_bytes())
    data[bytes(data).index(MEMBERS["m2.bin"]) + 1000] ^= 0xFF
    return rars.RarFile(bytes(data))


@pytest.mark.parametrize("threads", THREADS)
@pytest.mark.parametrize("in_place", [False, True])
def test_an_error_on_a_later_member_lists_the_members_before_it(tmp_path, threads, in_place):
    with pytest.raises(rars.ChecksumError) as raised:
        corrupted().extractall(tmp_path, in_place=in_place, options=rars.ReadOptions(threads=threads))
    written = raised.value.written
    assert [path.relative_to(tmp_path).as_posix() for path in written] == [
        "dir", "dir/m0.bin", "dir/m1.bin",
    ]
    assert sorted(written) == on_disk(tmp_path)


def test_extracting_one_member_that_fails_lists_nothing(tmp_path):
    with pytest.raises(rars.ChecksumError) as raised:
        corrupted().extract("dir/m2.bin", tmp_path, flatten=True)
    assert raised.value.written == []
    assert on_disk(tmp_path) == []


def test_a_volumes_iterators_own_exception_carries_what_was_kept(tmp_path):
    paths = volume_set(tmp_path)

    class Gone(Exception):
        pass

    def arriving():
        raise Gone
        yield

    out = tmp_path / "out"
    with rars.RarFile(paths[0]) as archive, pytest.raises(Gone) as raised:
        archive.extractall(out, volumes=arriving())
    assert raised.value.written
    assert sorted(raised.value.written) == on_disk(out)


def test_errors_raised_elsewhere_carry_none():
    with pytest.raises(rars.ChecksumError) as raised:
        corrupted().read("dir/m2.bin")
    assert raised.value.written is None
    token = rars.CancellationToken()
    token.cancel()
    with pytest.raises(rars.Cancelled) as raised:
        corrupted().read("dir/m0.bin", cancellation=token)
    assert raised.value.written is None
