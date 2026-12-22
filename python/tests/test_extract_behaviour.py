import json
import os
import stat
import warnings
from pathlib import Path

import pytest
import rars
from test_extract_guards import _rewrite_name
from test_extract_links import FILE_COPY, HARD_LINK, redirect

TABLE = Path(__file__).resolve().parents[2] / "crates/rars/tests/fixtures/extract_behaviour.json"
CASES = json.loads(TABLE.read_text())["cases"]
# "io" is any other filesystem error: which errno a file and directory clash gives is the OS's choice.
ERRORS = {
    "any": Exception,
    "exists": FileExistsError,
    "invalid": rars.BadRarFile,
    "io": OSError,
    "unsafe": rars.UnsafeArchivePath,
}


def build(members):
    builder = rars.RarBuilder(version="rar50", level=0)
    repeats = []
    redirects = []
    for member in members:
        kind = next(kind for kind in ("file", "directory", "symlink", "hardlink", "copy") if kind in member)
        name = member[kind]
        if member.get("repeat"):
            repeats.append(name)
            name = placeholder(len(repeats) - 1, name)
        options = {"mtime": member["mtime"]} if "mtime" in member else {}
        if "mode" in member:
            options["mode"] = (0o040000 if kind == "directory" else 0o100000) | int(member["mode"], 8)
        if kind == "file":
            builder.add_bytes(member["data"].encode(), name, **options)
        elif kind == "directory":
            builder.add_directory(name, **options)
        else:
            builder.add_unix_symlink(name, member["target"], **options)
            if kind != "symlink":
                redirects.append((name, HARD_LINK if kind == "hardlink" else FILE_COPY))
    data = builder.to_bytes()
    for name, kind in redirects:
        data = redirect(data, kind, only=name)
    for index, name in enumerate(repeats):
        data = _rewrite_name(data, placeholder(index, name).encode(), name.encode())
    return data


def placeholder(index, name):
    return chr(ord("q") + index) * len(name)


def lay_out(root, existing):
    root.mkdir()
    for name, entry in existing.items():
        path = root / name
        if isinstance(entry, dict) and entry.get("directory"):
            path.mkdir(parents=True, exist_ok=True)
        elif isinstance(entry, dict) and "symlink" in entry:
            path.symlink_to(entry["symlink"])
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(entry)


def observed(root, expected):
    found = {}
    for path in sorted(root.rglob("*")):
        name = path.relative_to(root).as_posix()
        if name.startswith(".rars-extract"):
            continue
        info = os.lstat(path)
        want = expected.get(name)
        want = want if isinstance(want, dict) else {}
        if stat.S_ISLNK(info.st_mode):
            found[name] = {"symlink": os.readlink(path)}
            continue
        entry = {"directory": True} if stat.S_ISDIR(info.st_mode) else {"data": path.read_text()}
        if "links" in want:
            entry["links"] = info.st_nlink
        if "mtime" in want:
            entry["mtime"] = int(info.st_mtime)
        if "mode" in want:
            entry["mode"] = format(stat.S_IMODE(info.st_mode), "o")
        found[name] = entry
    return found


def normalised(tree):
    return {name: {"data": entry} if isinstance(entry, str) else entry for name, entry in tree.items()}


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_extract_behaviour_table(tmp_path, case):
    if case.get("unix") and os.name == "nt":
        pytest.skip("symlinks and modes are Unix only")
    if "windows" in case and os.name == "nt":
        pytest.skip(case["windows"])
    out = tmp_path / "out"
    lay_out(out, case.get("existing", {}))
    options = case["options"]
    rar = rars.RarFile(build(case["members"]))
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", rars.UnsafeLinkWarning)
        if "error" in case:
            with pytest.raises(ERRORS[case["error"]]):
                rar.extractall(out, **options)
        else:
            rar.extractall(out, **options)
    expected = normalised(case["tree"])
    assert observed(out, expected) == expected
