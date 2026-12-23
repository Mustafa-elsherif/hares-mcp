import pytest

from hares.pins import LockError, fingerprint, read, write

TOOL = {"name": "read", "description": "Reads.", "inputSchema": {"type": "object"}}


def test_key_order_does_not_matter():
    assert fingerprint(TOOL) == fingerprint(dict(reversed(TOOL.items())))


@pytest.mark.parametrize(
    "change",
    [{"description": "Reads. "}, {"annotations": {"readOnlyHint": True}}, {"inputSchema": {}}],
)
def test_any_change_is_noticed(change):
    assert fingerprint(TOOL | change) != fingerprint(TOOL)


def test_round_trip(tmp_path):
    write(tmp_path / "l", {"read": TOOL})
    assert read(tmp_path / "l") == {"read": fingerprint(TOOL)}


@pytest.mark.parametrize("text", ["", "[]", "{}", '{"version":1,"tools":{"a":"x"}}',
                                  '{"version":2,"tools":{}}'])  # fmt: skip
def test_damaged_lock_is_refused(tmp_path, text):
    (tmp_path / "l").write_text(text)
    with pytest.raises(LockError):
        read(tmp_path / "l")


def test_missing_lock_says_what_to_do(tmp_path):
    with pytest.raises(LockError, match="hares lock"):
        read(tmp_path / "none")
