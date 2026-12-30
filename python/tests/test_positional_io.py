import concurrent.futures
import ctypes
import os
import random

import pytest
import rars

from test_mapped_extraction import (
    build,
    contents,
    expected,
    open_set,
    open_with_outputs_blocked,
    pieces,
    tree,
)


class Error(ctypes.Structure):
    _fields_ = [("kind", ctypes.c_int32), ("code", ctypes.c_int32), ("message", ctypes.c_char * 256)]


# CFUNCTYPE, not PYFUNCTYPE: ctypes releases the GIL around each call.
SIZE = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(Error))
READ_AT = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(Error)
)
WRITE_AT = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(Error)
)


class Table(ctypes.Structure):
    _fields_ = [
        ("version", ctypes.c_uint32),
        ("struct_size", ctypes.c_uint32),
        ("self", ctypes.c_void_p),
        ("size", SIZE),
        ("read_at", READ_AT),
        ("write_at", WRITE_AT),
    ]


NAME = b"rars_positional_io"
get_pointer = ctypes.pythonapi.PyCapsule_GetPointer
get_pointer.restype = ctypes.c_void_p
get_pointer.argtypes = [ctypes.py_object, ctypes.c_char_p]
is_valid = ctypes.pythonapi.PyCapsule_IsValid
is_valid.restype = ctypes.c_int
is_valid.argtypes = [ctypes.py_object, ctypes.c_char_p]


def table_of(capsule):
    assert is_valid(capsule, NAME)
    # Copied out, as a consumer does, so the capsule itself may go.
    copied = Table()
    ctypes.memmove(ctypes.addressof(copied), get_pointer(capsule, NAME), ctypes.sizeof(Table))
    return copied


def write_at(entry, offset, data):
    error = Error()
    buffer = ctypes.create_string_buffer(data, len(data))
    result = entry.write_at(entry.self, offset, buffer, len(data), ctypes.byref(error))
    return result, error


def read_at(entry, offset, length):
    error = Error()
    buffer = ctypes.create_string_buffer(length)
    result = entry.read_at(entry.self, offset, buffer, length, ctypes.byref(error))
    return result, buffer.raw, error


def test_the_table_is_version_one_and_complete(tmp_path):
    volumes, names = build(tmp_path)
    extraction, mapped = open_set(tmp_path, names)
    entry = table_of(mapped[0].__rars_positional_io__())
    assert entry.version == 1
    assert entry.struct_size >= ctypes.sizeof(Table)
    assert entry.size and entry.read_at and entry.write_at
    extraction.close(remove=True)


def test_writes_and_reads_from_threads_without_the_gil(tmp_path):
    volumes, names = build(tmp_path, volume_size=60_000, members=[("big.bin", random.Random(5).randbytes(200_000))])
    extraction, mapped = open_set(tmp_path, names)
    entries = [table_of(volume.__rars_positional_io__()) for volume in mapped]
    # Hold back the end of the last volume so the set stays open to read back.
    last = len(volumes) - 1
    items = [
        (index, offset, data[:-1] if (index, offset + len(data)) == (last, len(volumes[last])) else data)
        for index, offset, data in pieces(volumes, 700, 8)
    ]

    def write(item):
        index, offset, data = item
        result, error = write_at(entries[index], offset, data)
        assert result == 0, error.message
        result, back, error = read_at(entries[index], offset, len(data))
        assert result == 0, error.message
        assert back == data

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        list(pool.map(write, items))

    assert [member.state for member in extraction.status().members] == ["verified"]
    assert tree(tmp_path / "out") == expected(tmp_path, names)
    for index, (entry, data) in enumerate(zip(entries, volumes)):
        size = ctypes.c_uint64()
        error = Error()
        assert entry.size(entry.self, ctypes.byref(size), ctypes.byref(error)) == 0
        # Without its last byte, the last volume's end block can't fix its size.
        assert size.value == len(data) - (index == last)
        result, back, error = read_at(entry, 0, len(data))
        assert result == 0, error.message
        assert back == (data[:-1] + b"\0" if index == last else data)
    extraction.close(remove=True)


def test_calls_after_the_extraction_closes_fail_as_closed(tmp_path):
    volumes, names = build(tmp_path)
    extraction, mapped = open_set(tmp_path, names)
    entry = table_of(mapped[0].__rars_positional_io__())
    extraction.close(remove=True)
    result, error = write_at(entry, 0, b"data")
    assert (result, error.kind) == (-1, 2)
    result, _, error = read_at(entry, 0, 4)
    assert (result, error.kind) == (-1, 2)


def test_a_write_that_landed_tells_held_bytes_that_did_not_from_its_own(tmp_path):
    volumes, names = build(tmp_path, members=[("big.bin", contents(20_000, 1))])
    start = volumes[0].index(contents(20_000, 1)[:32])
    extraction, mapped, unblock = open_with_outputs_blocked(tmp_path, names)
    entries = [table_of(volume.__rars_positional_io__()) for volume in mapped]
    for entry, data in zip(entries[1:], volumes[1:]):
        assert write_at(entry, 0, data)[0] == 0

    result, error = write_at(entries[0], 0, volumes[0][:start])
    assert (result, error.kind) == (-1, 4)
    assert error.code != 0
    assert any(name.encode() in error.message for name in names[1:])
    assert mapped[0].received() == [(0, start)]
    result, error = write_at(entries[0], start, volumes[0][start:])
    assert (result, error.kind) == (-1, 1)
    assert names[0].encode() in error.message

    unblock()
    assert write_at(entries[0], start, volumes[0][start:])[0] == 0
    assert extraction.finish().state == "complete"


@pytest.mark.skipif(os.name == "nt", reason="resource module")
def test_a_write_over_held_bytes_that_fail_again_is_not_taken_for_the_one_that_failed(tmp_path):
    import resource

    member = contents(30_000, 1)
    volumes, names = build(tmp_path, members=[("big.bin", member)], volume_size=12_000)
    start = volumes[0].index(member[:32])
    extraction, mapped = open_set(tmp_path, names)
    # Held, as no header has come to place it.
    mapped[0].write(volumes[0][start:], start)

    soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    # The output takes the start of what is held and no more.
    resource.setrlimit(resource.RLIMIT_FSIZE, (4000, hard))
    try:
        with pytest.raises(rars.MappedWriteError) as raised:
            mapped[0].write(volumes[0][:start], 0)
        entry = table_of(mapped[0].__rars_positional_io__())
        result, error = write_at(entry, start, volumes[0][start : start + 1000])
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))

    assert (raised.value.is_held, raised.value.offset) == (True, start)
    assert (result, error.kind) == (-1, 4)
    for volume, data in zip(mapped[1:], volumes[1:]):
        volume.write(data, 0)
    assert extraction.finish().state == "complete"
    assert tree(tmp_path / "out") == expected(tmp_path, names)
