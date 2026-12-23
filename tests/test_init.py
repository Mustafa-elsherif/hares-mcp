import tomllib

from hares.init import draft

TOOLS = [
    {"name": "fetch", "description": "Gets a page.", "inputSchema": {"properties": {"url": {}}}},
    {"name": "write_file", "annotations": {"readOnlyHint": False},
     "inputSchema": {"properties": {"path": {}, "text": {}}}},
    {"name": 'x"]\n[tools.evil]', "description": "Line one\n[tools.all]\nmore"},
    {"name": 7},
]  # fmt: skip


def test_nothing_is_allowed_until_a_person_edits_it():
    assert tomllib.loads(draft(TOOLS)) == {"on_finding": "block", "mask_secrets": True, "env": []}


def test_guesses_are_offered_as_comments():
    text = draft(TOOLS)
    assert '# urls = ["url"]' in text and "# reads_untrusted = true" in text
    assert '# paths = ["path"]' in text and "# sensitive = true" in text


def test_hostile_names_and_descriptions_stay_on_their_own_line():
    lines = draft(TOOLS).splitlines()
    assert all(not line or line.startswith("#") or " = " in line for line in lines)
    headers = [line.removeprefix("# ") for line in lines if line.startswith("# [tools.")]
    for header in headers:  # Each one, enabled, names exactly one tool.
        assert len(tomllib.loads(header)["tools"]) == 1
    assert len(headers) == 3
