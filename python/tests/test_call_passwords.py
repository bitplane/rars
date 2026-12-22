from pathlib import Path

import pytest
import rars


FORMATS = ["rar15", "rar20", "rar29", "rar50"]
PAYLOAD = b"secret payload " * 64
ENCRYPTED = Path(__file__).resolve().parents[2] / "crates/rars/tests/fixtures/rar15_40/encrypted"


def encrypted(format, compressed=True):
    builder = rars.RarBuilder(version=format, level=3 if compressed else 0, password="right")
    builder.add_bytes(PAYLOAD, "file")
    return builder.to_bytes()


def calls(archive, tmp_path, password):
    return {
        "read": lambda: archive.read("file", password=password),
        "read_many": lambda: archive.read_many(["file"], password=password),
        "open": lambda: archive.open("file", password=password).read(),
        "extract": lambda: archive.extract("file", tmp_path / "one", password=password),
        "extractall": lambda: archive.extractall(tmp_path / "all", password=password),
        "testrar": lambda: archive.testrar(password=password),
    }


@pytest.mark.parametrize("format", FORMATS)
@pytest.mark.parametrize("compressed", [False, True])
@pytest.mark.parametrize(
    "call", ["read", "read_many", "open", "extract", "extractall", "testrar"]
)
def test_a_call_password_wins_over_the_open_password(tmp_path, format, compressed, call):
    archive = rars.RarFile(encrypted(format, compressed), password="right")
    with pytest.raises(rars.BadPassword):
        calls(archive, tmp_path, "wrong")[call]()
    assert archive.read("file") == PAYLOAD


@pytest.mark.parametrize("format", FORMATS)
def test_a_cached_key_never_stands_in_for_another_password(format):
    archive = rars.RarFile(encrypted(format))
    assert archive.read("file", password="right") == PAYLOAD
    with pytest.raises(rars.BadPassword):
        archive.read("file", password="wrong")
    assert archive.read("file", password="right") == PAYLOAD


@pytest.mark.parametrize("format", FORMATS)
def test_a_call_password_opens_an_archive_opened_without_one(tmp_path, format):
    archive = rars.RarFile(encrypted(format))
    for call in calls(archive, tmp_path, "right").values():
        call()
    assert archive.read("file", password="right") == PAYLOAD


@pytest.mark.parametrize("format", FORMATS)
@pytest.mark.parametrize("preserve", [True, False])
def test_a_rewrite_password_wins_over_the_open_password(format, preserve):
    def rewritten(opened, **given):
        source = rars.RarFile(encrypted(format), password=opened)
        data = rars.RarBuilder.from_archive(source, preserve=preserve, **given).to_bytes()
        # Preserving keeps the encryption, under the password the source was read with.
        return rars.RarFile(data).read("file", password="right" if preserve else None)

    assert rewritten(None, password="right") == PAYLOAD
    if format != "rar50":  # RAR 5 refuses a wrong password when opened.
        assert rewritten("wrong", password="right") == PAYLOAD
    assert rewritten("right") == PAYLOAD
    with pytest.raises(rars.BadPassword):
        rewritten("right", password="wrong")


def test_a_call_password_wins_in_later_volumes(tmp_path):
    builder = rars.RarBuilder(version="rar50", level=0, volume_size=4096, password="right")
    builder.add_bytes(bytes(range(256)) * 64, "large.bin")
    paths = builder.write(tmp_path / "set.part01.rar")
    archive = rars.RarFile(paths[0], password="right")
    with pytest.raises(rars.BadPassword):
        archive.read("large.bin", password="wrong")
    with pytest.raises(rars.BadPassword):
        archive.testrar(password="wrong")
    assert archive.read("large.bin") == bytes(range(256)) * 64


@pytest.mark.parametrize("format", FORMATS)
def test_a_wrong_open_password_is_reported_by_the_calls_that_need_it(tmp_path, format):
    archive = rars.RarFile(encrypted(format), password="wrong")
    assert archive.namelist() == ["file"]
    for call in calls(archive, tmp_path, None).values():
        with pytest.raises(rars.BadPassword):
            call()
    assert archive.read("file", password="right") == PAYLOAD


def file_blocks(name, password):
    """A one-member archive's main header, file block and 8-byte end block."""
    builder = rars.RarBuilder(version="rar50", level=0, password=password)
    builder.add_bytes(name.encode(), name)
    data = builder.to_bytes()
    # The signature, the main header's CRC32 and its one-byte size.
    start = 8 + 4 + 1 + data[12]
    return data[:start], data[start:-8], data[-8:]


def two_passwords():
    head, two, end = file_blocks("two", "mine")
    return head + file_blocks("one", "other")[1] + two + file_blocks("three", "other")[1] + end


def test_members_with_another_password_go_to_on_member_error(tmp_path):
    archive = rars.RarFile(two_passwords(), password="mine")
    assert archive.read("two") == b"two"
    failed = []
    archive.testrar(on_member_error=failed.append)
    assert [(type(error), error.member) for error in failed] == [
        (rars.BadPassword, "one"),
        (rars.BadPassword, "three"),
    ]
    failed.clear()
    written = archive.extractall(tmp_path, on_member_error=failed.append)
    assert [path.name for path in written] == ["two"]
    assert [error.member for error in failed] == ["one", "three"]
    with pytest.raises(rars.BadPassword):
        archive.testrar()

    # One that opens nothing still ends the call.
    failed.clear()
    with pytest.raises(rars.BadPassword):
        archive.testrar(password="neither", on_member_error=failed.append)
    assert failed == []
    assert rars.check_password(two_passwords(), ["mine", "other"]).correct is None


def test_a_damaged_rar4_member_goes_to_on_member_error_once_the_password_is_proven():
    builder = rars.RarBuilder(version="rar29", level=0, password="right")
    for name in ["one", "two", "three"]:
        builder.add_bytes(bytes(2000), name)
    intact = builder.to_bytes()

    def damaged(member):
        data = bytearray(intact)
        data[len(data) * (2 * member + 1) // 6] ^= 1
        return rars.RarFile(bytes(data), password="right")

    failed = []
    damaged(1).testrar(on_member_error=failed.append)
    assert [error.member for error in failed] == ["two"]
    assert not isinstance(failed[0], rars.BadPassword)

    failed.clear()
    with pytest.raises(rars.BadPassword, match="one"):
        damaged(0).testrar(on_member_error=failed.append)
    assert failed == []


@pytest.mark.parametrize("name", ["header_rar300_password.rar", "header_rar420_password.rar"])
def test_a_wrong_password_on_rar4_header_encryption_raises_at_open(name):
    with pytest.raises(rars.BadPassword):
        rars.RarFile(ENCRYPTED / name, password="wrong")
    assert rars.RarFile(ENCRYPTED / name, password="password").namelist() == ["hello.txt"]


@pytest.mark.parametrize("call", [
    lambda archive, tmp_path: archive.read("file", pwd="right"),
    lambda archive, tmp_path: archive.read_many(["file"], pwd="right"),
    lambda archive, tmp_path: archive.open("file", pwd="right"),
    lambda archive, tmp_path: archive.extract("file", tmp_path, pwd="right"),
    lambda archive, tmp_path: archive.extractall(tmp_path, pwd="right"),
    lambda archive, tmp_path: archive.testrar(pwd="right"),
    lambda archive, tmp_path: archive.read_comment(pwd="right"),
    lambda archive, tmp_path: archive.member_comment("file", pwd="right"),
    lambda archive, tmp_path: archive.readlink("file", pwd="right"),
], ids=["read", "read_many", "open", "extract", "extractall", "testrar", "read_comment", "member_comment", "readlink"])
def test_the_per_call_password_keyword_is_password(tmp_path, call):
    archive = rars.RarFile(encrypted("rar50"))
    with pytest.raises(TypeError, match="pwd"):
        call(archive, tmp_path)
