import pytest
import rars


FORMATS = ["rar13", "rar14", "rar15", "rar20", "rar29", "rar30", "rar40", "rar50", "rar70"]


def make_archive(format="rar50", solid=False):
    builder = rars.RarBuilder(
        version=format, solid=solid, level=0 if not solid or format in ("rar50", "rar70") else 3
    )
    builder.add_bytes(b"first", "first")
    builder.add_bytes(b"second!", "second")
    builder.add_bytes(b"end", "last")
    return rars.RarFile(builder.to_bytes())


@pytest.mark.parametrize("format", FORMATS)
@pytest.mark.parametrize("method", ["read", "open", "extract", "extractall", "testrar"])
def test_member_limits_apply_before_publication_and_do_not_change_defaults(tmp_path, format, method):
    archive = make_archive(format)
    options = rars.ReadOptions(max_member_output_bytes=4)
    target = tmp_path / "first"
    target.write_bytes(b"keep")
    with pytest.raises(rars.LimitExceeded):
        if method in ("read", "open"):
            getattr(archive, method)("first", options=options)
        elif method == "extract":
            archive.extract("first", tmp_path, overwrite=True, options=options)
        elif method == "extractall":
            archive.extractall(tmp_path, overwrite=True, options=options)
        else:
            archive.testrar(options=options)
    assert target.read_bytes() == b"keep"
    assert list(tmp_path.iterdir()) == [target]
    assert archive.read("first") == b"first"
    archive.testrar()


@pytest.mark.parametrize("format", FORMATS)
@pytest.mark.parametrize("solid", [False, True])
def test_total_budget_counts_solid_dependencies_and_resets_per_call(tmp_path, format, solid):
    archive = make_archive(format, solid)
    required = 15 if solid else 3
    options = rars.ReadOptions(max_total_output_bytes=required)
    for _ in range(2):
        assert archive.read("last", options=options) == b"end"
        assert archive.open("last", options=options).read() == b"end"
    too_small = rars.ReadOptions(max_total_output_bytes=required - 1)
    with pytest.raises(rars.LimitExceeded) as refused:
        archive.read("last", options=too_small)
    assert refused.value.limit_kind == "total_output"
    assert refused.value.limit == required - 1
    assert refused.value.required > refused.value.limit
    assert refused.value.used is not None
    assert refused.value.dictionary_size is None
    with pytest.raises(rars.LimitExceeded):
        archive.extractall(tmp_path, members=["last"], options=too_small)
    assert list(tmp_path.iterdir()) == []
    assert archive.extractall(tmp_path, members=["last"], options=options) == [tmp_path / "last"]
    assert (tmp_path / "last").read_bytes() == b"end"
    with pytest.raises(rars.LimitExceeded):
        archive.testrar(options=rars.ReadOptions(max_total_output_bytes=14))
    archive.testrar(options=rars.ReadOptions(max_total_output_bytes=15))


@pytest.mark.parametrize("method", ["read", "open", "extract", "extractall", "testrar"])
@pytest.mark.parametrize("empty_selection", [False, True])
def test_cancelled_reader_operations_do_no_output_work(tmp_path, method, empty_selection):
    archive = make_archive()
    token = rars.CancellationToken()
    token.cancel()
    name = "missing" if empty_selection else "first"
    with pytest.raises(rars.Cancelled):
        if method in ("read", "open"):
            getattr(archive, method)(name, cancellation=token)
        elif method == "extract":
            archive.extract(name, tmp_path, cancellation=token)
        elif method == "extractall":
            archive.extractall(tmp_path, members=[] if empty_selection else None, cancellation=token)
        else:
            archive.testrar(cancellation=token)
    assert list(tmp_path.iterdir()) == []
    assert archive.read("first") == b"first"


def test_a_cancelled_test_takes_none_of_the_volumes(tmp_path):
    builder = rars.RarBuilder(level=0, volume_size=1000)
    builder.add_bytes(b"x" * 3000, "file")
    first, *later = builder.write(tmp_path / "set.rar")
    volumes = iter(later)
    token = rars.CancellationToken()
    token.cancel()
    with pytest.raises(rars.Cancelled):
        rars.RarFile(first).testrar(
            volumes=volumes, cancellation=token,
            options=rars.ReadOptions(legacy_name_encoding="detect"))
    assert list(volumes) == later


def test_options_are_immutable_reusable_and_preserve_password_handling():
    builder = rars.RarBuilder(password="secret")
    builder.add_bytes(b"encrypted payload", "file")
    archive = rars.RarFile(builder.to_bytes())
    token = rars.CancellationToken()
    options = rars.ReadOptions(max_total_output_bytes=17)
    assert options.max_total_output_bytes == 17
    assert options.max_member_output_bytes is None
    with pytest.raises(AttributeError):
        options.max_total_output_bytes = 100
    with pytest.raises(rars.PasswordRequired):
        archive.read("file", options=options, cancellation=token)
    assert archive.read("file", password="secret", options=options, cancellation=token) == b"encrypted payload"
    archive.testrar(password="secret", options=options, cancellation=token)
    assert not token.is_cancelled()
    for value in [-1, 2**64]:
        with pytest.raises(OverflowError):
            rars.ReadOptions(max_total_output_bytes=value)


@pytest.mark.parametrize("threads", [0, 1, 2, None])
def test_thread_cap_extracts_and_tests_the_same_bytes(tmp_path, threads):
    builder = rars.RarBuilder()
    payloads = {f"m{index}": bytes([index]) * 300_000 + b"tail" for index in range(6)}
    for name, payload in payloads.items():
        builder.add_bytes(payload, name)
    archive = rars.RarFile(builder.to_bytes())
    options = rars.ReadOptions(threads=threads, max_rar50_buffered_member_bytes=0)
    assert options.threads == threads
    archive.extractall(tmp_path, options=options)
    archive.testrar(options=options)
    for name, payload in payloads.items():
        assert (tmp_path / name).read_bytes() == payload
    with pytest.raises(OverflowError):
        rars.ReadOptions(threads=-1)


@pytest.mark.parametrize("format", ["rar50", "rar70"])
def test_rar5_dictionary_policy_and_streaming_decode_option(format):
    builder = rars.RarBuilder(version=format)
    payload = b"repeated text\n" * 1000
    builder.add_bytes(payload, "file")
    archive = rars.RarFile(builder.to_bytes())
    refused = rars.ReadOptions(max_rar50_dictionary_bytes=0)
    with pytest.raises(rars.LimitExceeded):
        archive.read("file", options=refused)
    with pytest.raises(rars.LimitExceeded):
        archive.testrar(options=refused)
    streaming = rars.ReadOptions(max_rar50_buffered_member_bytes=0)
    assert archive.read("file", options=streaming) == payload
    archive.testrar(options=streaming)


@pytest.mark.parametrize("format", FORMATS)
def test_selected_extraction_keeps_empty_files_and_completed_prefixes(tmp_path, format):
    builder = rars.RarBuilder(version=format, level=0)
    builder.add_bytes(b"", "empty")
    builder.add_bytes(b"first", "first")
    builder.add_bytes(b"second", "second")
    archive = rars.RarFile(builder.to_bytes())
    zero = rars.ReadOptions(max_total_output_bytes=0)
    assert archive.extract("empty", tmp_path, options=zero) == tmp_path / "empty"
    assert (tmp_path / "empty").read_bytes() == b""
    with pytest.raises(rars.LimitExceeded):
        archive.extractall(tmp_path, members=["first", "second"],
                           options=rars.ReadOptions(max_total_output_bytes=5))
    assert (tmp_path / "first").read_bytes() == b"first"
    assert not (tmp_path / "second").exists()


@pytest.mark.parametrize("format", FORMATS)
@pytest.mark.parametrize("from_path", [False, True])
def test_open_options_are_defaults_that_a_calls_options_replace(tmp_path, format, from_path):
    builder = rars.RarBuilder(version=format, level=0)
    builder.add_bytes(b"payload", "file")
    data = builder.to_bytes()
    path = tmp_path / "archive.rar"
    path.write_bytes(data)
    def open_archive(options, cancellation=None):
        if from_path:
            return rars.RarFile(path, options=options, cancellation=cancellation)
        return rars.RarFile(data, options=options, cancellation=cancellation)
    for options in [rars.ReadOptions(max_header_count=0), rars.ReadOptions(max_header_bytes=0)]:
        with pytest.raises(rars.LimitExceeded):
            open_archive(options)
    token = rars.CancellationToken()
    token.cancel()
    with pytest.raises(rars.Cancelled):
        open_archive(None, cancellation=token)
    options = rars.ReadOptions(max_header_count=100, max_header_bytes=10000, max_member_output_bytes=0)
    assert options.max_header_count == 100
    archive = open_archive(options)
    with pytest.raises(rars.LimitExceeded):
        archive.read("file")
    with pytest.raises(rars.LimitExceeded):
        archive.extractall(tmp_path / "out")
    with pytest.raises(rars.LimitExceeded):
        archive.testrar()
    assert archive.read("file", options=rars.ReadOptions()) == b"payload"
    # Opening's cancellation is not a default.
    token = rars.CancellationToken()
    archive = open_archive(None, cancellation=token)
    token.cancel()
    assert archive.read("file") == b"payload"
    with pytest.raises(AttributeError):
        options.max_header_bytes = 100


@pytest.mark.parametrize("format", ["rar14", "rar29", "rar50", "rar70"])
def test_volume_policies_cover_parsing_and_logical_member_limits(tmp_path, format):
    payload = b"split payload " * 1000
    builder = rars.RarBuilder(version=format, level=0, volume_size=1024)
    builder.add_bytes(payload, "file")
    paths = builder.write(tmp_path / "archive.rar")
    assert len(paths) > 1
    output = tmp_path / "output"
    output.mkdir()
    target = output / "file"
    target.write_bytes(b"keep")
    # Header limits trip on the second volume, after the member is staged; the old file survives either way.
    for options in [rars.ReadOptions(max_member_output_bytes=len(payload) - 1),
                    rars.ReadOptions(max_total_output_bytes=len(payload) - 1),
                    rars.ReadOptions(max_header_count=0),
                    rars.ReadOptions(max_header_bytes=0)]:
        with pytest.raises(rars.LimitExceeded):
            rars.RarFile(paths[0]).testrar(options=options, volumes=paths[1:])
        with pytest.raises(rars.LimitExceeded):
            rars.RarFile(paths[0]).extractall(output, overwrite=True, options=options, volumes=paths[1:])
        assert target.read_bytes() == b"keep"
    options = rars.ReadOptions(max_member_output_bytes=len(payload), max_total_output_bytes=len(payload))
    rars.RarFile(paths[0]).testrar(options=options, volumes=paths[1:])
    rars.RarFile(paths[0]).extractall(output, overwrite=True, options=options, volumes=paths[1:])
    assert target.read_bytes() == payload
    token = rars.CancellationToken()
    token.cancel()
    with pytest.raises(rars.Cancelled):
        rars.RarFile(paths[0]).testrar(cancellation=token, volumes=[tmp_path / "missing.rar"])
    with pytest.raises(rars.Cancelled):
        rars.RarFile(paths[0]).extractall(output, cancellation=token, volumes=[tmp_path / "missing.rar"])
