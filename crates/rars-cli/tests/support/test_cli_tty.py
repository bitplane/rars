"""Focused Unix CLI password regressions using actual controlling terminals."""
import errno
import os
from pathlib import Path
import pty
import select
import shutil
import signal
import subprocess
import sys
import time
import termios


def run_terminal(binary, arguments, password=None):
    pid, master = pty.fork()
    if pid == 0:
        # CI has no TERM, and a terminal without one gets no progress bar.
        os.execve(binary, [binary, *arguments], {**os.environ, "TERM": "xterm"})
    output = bytearray()
    sent = False
    status = None
    reaped = False
    deadline = time.monotonic() + 15
    try:
        while time.monotonic() < deadline:
            readable, _, _ = select.select([master], [], [], 0.1)
            if readable:
                try:
                    block = os.read(master, 8192)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    break
                if not block:
                    break
                output.extend(block)
            if password is not None and b"password: " in output and not sent:
                # rpassword prints its prompt before disabling echo. Check the
                # terminal state even without new output: disabling echo itself
                # produces no bytes on the master.
                if not termios.tcgetattr(master)[3] & termios.ECHO:
                    os.write(master, password + b"\n")
                    sent = True
            if not reaped:
                done, candidate = os.waitpid(pid, os.WNOHANG)
                if done:
                    status = candidate
                    reaped = True
        else:
            raise AssertionError(f"password prompt timed out: {bytes(output)!r}")
        if not reaped:
            _, status = os.waitpid(pid, 0)
            reaped = True
        code = os.waitstatus_to_exitcode(status)
        return code, bytes(output), sent
    finally:
        os.close(master)
        if not reaped:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass


def prompted(binary, fixture, password, expected_code):
    code, output, sent = run_terminal(binary, ["--threads", "1", "--progress", "never", "test", str(fixture)], password)
    assert sent, output
    assert code == expected_code, (code, output)
    if expected_code == 0:
        assert b"OK hello.txt" in output, output
    assert password + b"\r\n" not in output, "password was echoed"


def prompt_readiness_regression():
    # Deliberately separate prompt publication from echo suppression to expose
    # the ordering that was intermittently hit under CI scheduling.
    child = """
import sys, termios, time
print('password: ', end='', flush=True)
time.sleep(0.2)
settings = termios.tcgetattr(0)
settings[3] &= ~termios.ECHO
termios.tcsetattr(0, termios.TCSANOW, settings)
assert sys.stdin.readline() == 'terminal-secret\\n'
"""
    code, output, sent = run_terminal(sys.executable, ["-c", child], b"terminal-secret")
    assert sent and code == 0, (code, output, sent)
    assert b"terminal-secret" not in output, "harness sent input before echo was disabled"


def progress_suite(binary, directory):
    source = directory / "input"
    source.write_bytes(b"payload" * 100)
    for version in ["rar15", "rar50"]:
        archive = directory / f"{version}.rar"
        code, output, _ = run_terminal(binary, ["--threads", "1", "--progress", "always", "add", "--format", version, "--store", str(archive), str(source)])
        assert code == 0, (code, output)
        assert archive.is_file()
        result = subprocess.run([binary, "--threads", "1", "test", str(archive)], capture_output=True, timeout=15)
        assert result.returncode == 0, result.stderr
        # Bar and output share the terminal, and must not share lines.
        for arguments, expected in [(["test"], b"OK input"), (["x", str(directory / f"{version}-out")], b"x input")]:
            command, *rest = arguments
            code, output, _ = run_terminal(binary, ["--threads", "1", command, str(archive), *rest])
            assert code == 0, (code, output)
            assert b"\x1b[" in output, output
            lines = [line.rpartition(b"\x1b[2K")[2].rpartition(b"\r")[2] for line in output.split(b"\r\n")]
            assert expected in lines, output
    print("terminal progress creation and verification passed")


PROMPTS = (b"[Q]uit ", b"Enter new name: ")
QUESTION = (
    "Would you like to replace the existing file {}\n"
    "     4 bytes, modified on 2020-09-13 12:26\n"
    "with a new one\n"
    "{:>6} bytes, modified on 2023-11-14 22:13\n"
    "\n[Y]es, [N]o, [A]ll, n[E]ver, {}[Q]uit "
)


def answer(binary, directory, arguments, answers):
    """Runs `binary` on a terminal, giving one answer at each prompt."""
    pid, master = pty.fork()
    if pid == 0:
        os.chdir(directory)
        # Ignored in a job a shell script runs in the background.
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        os.execve(binary, [binary, *arguments], {**os.environ, "TZ": "UTC"})
    output, answered, answers = bytearray(), 0, list(answers)
    deadline = time.monotonic() + 15
    try:
        while True:
            assert time.monotonic() < deadline, f"timed out: {bytes(output)!r}"
            if not select.select([master], [], [], 0.1)[0]:
                continue
            try:
                block = os.read(master, 8192)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                break
            if not block:
                break
            output.extend(block)
            if output[answered:].endswith(PROMPTS):
                assert answers, f"asked once too often: {bytes(output)!r}"
                os.write(master, answers.pop(0))
                answered = len(output)
    except BaseException:
        os.kill(pid, signal.SIGKILL)
        raise
    finally:
        os.close(master)
        _, status = os.waitpid(pid, 0)
    assert not answers, f"never asked for {answers}: {bytes(output)!r}"
    return os.waitstatus_to_exitcode(status), output.decode().replace("\r\n", "\n")


def overwrite_suite(binary, directory):
    """`abc.rar` holds a.txt, b.txt and c.txt, `repeat.rar` a.txt twice, and `links.rar`
    a.txt and link.txt, a symlink; each file is `new`, its name and a newline."""
    fresh = {name: f"new {name}\n" for name in ["a.txt", "b.txt", "c.txt"]}

    def case(answers, code, expected, archives="abc.rar", existing=("a.txt", "b.txt", "c.txt"), switches=()):
        work = directory / "work"
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir()
        for name in existing:
            path = work / name
            path.parent.mkdir(exist_ok=True)
            path.write_text("old\n")
            os.utime(path, (1_600_000_000, 1_600_000_000))
        target = str(directory / archives)
        found, output = answer(binary, work, ["x", *switches, target], answers)
        files = {str(path.relative_to(work)): path.read_text()
                 for path in work.rglob("*") if path.is_file() and not path.is_symlink()}
        assert found == code, (answers, found, output)
        assert files == expected, (answers, files, output)
        return output

    old = dict.fromkeys(fresh, "old\n")
    rename = "[R]ename, "

    output = case([b"y\n", b"n\n", b"Yes\n"], 0, {**fresh, "b.txt": "old\n"})
    for name in fresh:
        assert QUESTION.format(name, 10, rename) in output, output
    # Nothing is asked about what isn't there.
    case([b"y\n"], 0, fresh, existing=["b.txt"])
    # Keeping everything selects nothing.
    assert "No files to extract" in case([b"n\n"] * 3, 10, old)
    case([b"n\n", b"A\n"], 0, {**fresh, "a.txt": "old\n"})
    case([b"y\n", b"e\n"], 0, {**old, "a.txt": fresh["a.txt"]})
    # All and never hold for the archives after this one.
    case([b"a\n"], 0, fresh, archives="abc*.rar")
    case([b"e\n"], 10, old, archives="abc*.rar")

    # There is no default, and only the first letter counts.
    output = case([b"\n", b" y\n", b"x\n", b"n\n", b"a\n"], 0, {**fresh, "a.txt": "old\n"})
    assert output.count("Would you like") == 2 and output.count("[Q]uit ") == 5, output

    # A new name is asked about in turn when it is taken too.
    case([b"r\n", b"d.txt\n", b"a\n"], 0, {**fresh, "a.txt": "old\n", "d.txt": fresh["a.txt"]})
    output = case([b"r\n", b"b.txt\n", b"y\n", b"e\n"], 0, {**old, "b.txt": fresh["a.txt"]})
    assert output.count("existing file b.txt") == 2, output
    case([b"r\n", b"sub/d.txt\n", b"e\n"], 0, {**old, "sub/d.txt": fresh["a.txt"]})
    # Not outside the destination.
    for name in [b"../out.txt", b"", str(directory / "out.txt").encode()]:
        output = case([b"r\n", name + b"\n", b"e\n"], 10, old)
        assert "Cannot create" in output, output
        assert not (directory / "out.txt").exists()

    # What was extracted before quitting stays, and no other archive is read.
    output = case([b"y\n", b"q\n"], 255, {**old, "a.txt": fresh["a.txt"]}, archives="abc*.rar")
    assert output.endswith("Program aborted\n"), output
    for answers in [[b"\x04"], [b"r\n", b"\x04"]]:
        output = case(answers, 12, old)
        assert "Read error in the file stdin" in output, output

    # So does Ctrl-C at any question, with what was staged removed.
    for answers in [[b"y\n", b"\x03"], [b"y\n", b"r\n", b"\x03"]]:
        case(answers, -signal.SIGINT, {**old, "a.txt": fresh["a.txt"]})
        assert not [path for path in (directory / "work").rglob(".rars-*")]

    # A name repeated in the archive asks about the file just written.
    output = case([b"y\n"], 0, {"a.txt": "again\n"}, archives="repeat.rar", existing=())
    assert output.count("Would you like") == 1, output
    case([b"n\n"], 0, {"a.txt": fresh["a.txt"]}, archives="repeat.rar", existing=())

    # A link can't be renamed.
    links = ("a.txt", "link.txt")
    output = case([b"y\n", b"r\n", b"n\n"], 0, {"a.txt": fresh["a.txt"], "link.txt": "old\n"},
                  archives="links.rar", existing=links)
    assert "[Y]es, [N]o, [A]ll, n[E]ver, [Q]uit " in output, output
    case([b"y\n", b"y\n"], 0, {"a.txt": fresh["a.txt"]}, archives="links.rar", existing=links)

    # The switches answer for themselves, and -idq hides only the rest.
    case([], 0, fresh, switches=["-y"])
    case([], 10, old, switches=["-o-"])
    output = case([b"a\n"], 0, fresh, switches=["-idq"])
    assert "Extracting" not in output and "Would you like" in output, output
    print("overwrite questions passed")


def main():
    binary = os.path.abspath(sys.argv[1])
    suite, directory = sys.argv[2:]
    if suite == "progress":
        progress_suite(binary, Path(directory))
        return
    if suite == "overwrite":
        overwrite_suite(binary, Path(directory))
        return
    assert suite == "password"
    fixtures = Path(directory)
    prompt_readiness_regression()
    header = fixtures / "header_rar300_password.rar"
    prompted(binary, header, b"password", 0)
    wrong = subprocess.run([binary, "--threads", "1", "test", "--password", "wrong-password", str(header)],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
    assert wrong.returncode != 0
    # Legacy header encryption has no independent password verifier. Prompted
    # retries must preserve the same error class as an explicit password.
    prompted(binary, header, b"wrong-password", wrong.returncode)
    prompted(binary, fixtures / "per_file_rar300_password.rar", b"password", 0)
    # stdin is a terminal, but this isolated session deliberately has no /dev/tty.
    for fixture in [header, fixtures / "per_file_rar300_password.rar"]:
        master, slave = pty.openpty()
        try:
            result = subprocess.run(
                [binary, "--threads", "1", "test", str(fixture)],
                stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True, timeout=15,
            )
            assert result.returncode == 1, (result.returncode, result.stderr)
        finally:
            os.close(master)
            os.close(slave)
    print("controlling-terminal success/retry/wrong-password and unavailable-terminal cases passed")


if __name__ == "__main__":
    main()
