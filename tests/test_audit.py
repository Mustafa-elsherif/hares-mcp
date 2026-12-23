import stat
import threading

import pytest

from hares.audit import Audit, BrokenLog, verify


@pytest.fixture
def log(tmp_path):
    path = tmp_path / "a.jsonl"
    audit = Audit(path)
    for i in range(4):
        audit.record("allowed", tool=f"t{i}")
    audit.close()
    return path


def test_valid_log(log):
    assert verify(log)[0] == 4
    assert stat.S_IMODE(log.stat().st_mode) == 0o600


def test_a_later_session_continues_the_chain(log):
    audit = Audit(log)
    audit.record("allowed", tool="again")
    audit.close()
    assert verify(log)[0] == 5


@pytest.mark.parametrize(
    "tamper",
    [
        lambda lines: [lines[0].replace("t0", "tX"), *lines[1:]],
        lambda lines: [lines[1], lines[0], *lines[2:]],
        lambda lines: [lines[0], *lines[2:]],
        lambda lines: lines[1:],
        lambda lines: [*lines, "junk\n"],
    ],
)
def test_tampering_is_noticed(log, tamper):
    log.write_text("".join(tamper(log.read_text().splitlines(keepends=True))))
    with pytest.raises(BrokenLog):
        verify(log)
    with pytest.raises(BrokenLog):
        Audit(log)


def test_cutting_the_end_changes_the_last_hash(log):
    _, last = verify(log)
    log.write_text("".join(log.read_text().splitlines(keepends=True)[:-1]))
    assert verify(log)[1] != last


def test_threads_do_not_break_the_chain(tmp_path):
    audit = Audit(tmp_path / "t")
    threads = [
        threading.Thread(target=lambda: [audit.record("x") for _ in range(50)]) for _ in range(4)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert verify(tmp_path / "t")[0] == 200


def test_a_saved_hash_catches_a_rebuilt_log(log, tmp_path, capsys):
    from hares.cli import main

    _, saved = verify(log)
    assert main(["verify", str(log), "--expect", saved]) == 0
    rebuilt = tmp_path / "new.jsonl"
    audit = Audit(rebuilt)  # A clean chain with nothing incriminating in it.
    audit.record("allowed", tool="t0")
    audit.close()
    assert main(["verify", str(rebuilt), "--expect", saved]) == 1
    assert "rebuilt" in capsys.readouterr().err
