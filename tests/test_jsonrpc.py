import pytest

from hares.jsonrpc import MAX_LINE, BadMessage, dump, error, parse


def test_round_trip_stays_on_one_line():
    message = {"jsonrpc": "2.0", "id": 1, "method": "x", "params": {"t": "سطر\nآخر"}}
    line = dump(message)
    assert line.count(b"\n") == 1
    assert parse(line) == message


@pytest.mark.parametrize(
    "line",
    [
        b"", b"[]", b"{}", b"nope", b"\xff\xfe",
        b'{"jsonrpc":"1.0"}',
        b'{"jsonrpc":"2.0","method":"a","method":"b"}',
        b'{"jsonrpc":"2.0","params":{"path":"/ok","path":"/etc"}}',
        b'{"jsonrpc":"2.0","id":true}',
        b'{"jsonrpc":"2.0","id":{}}',
        b'{"jsonrpc":"2.0","method":5}',
        b'{"jsonrpc":"2.0","params":NaN}',
        b'{"jsonrpc":"2.0","params":' + b"[" * 100 + b"]" * 100 + b"}",
        b'{"jsonrpc":"2.0","params":' + b"[" * 200_000 + b"]" * 200_000 + b"}",
    ],
)  # fmt: skip
def test_unsafe_lines_are_refused(line):
    with pytest.raises(BadMessage):
        parse(line)


def test_size_limit():
    with pytest.raises(BadMessage, match="large"):
        parse(b" " * (MAX_LINE + 1))


def test_error_names_the_guard():
    assert "Hares" in error(3, "why")["error"]["message"]
