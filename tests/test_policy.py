from pathlib import Path

import pytest

from hares.policy import Denied, PolicyError, check, load


def make(tmp_path, text):
    path = tmp_path / "policy.toml"
    path.write_text(text, encoding="utf-8")
    return load(path)


@pytest.fixture
def files(tmp_path):
    (tmp_path / "work").mkdir()
    (tmp_path / "work-secret").mkdir()
    (tmp_path / "work" / "link").symlink_to(tmp_path / "work-secret")
    rule = make(tmp_path, '[tools.read]\npaths=["path"]\nroots=["work"]\n').tools["read"]
    return tmp_path, rule


def test_path_inside_the_folder(files):
    root, rule = files
    check(rule, {"path": str(root / "work" / "a.txt")})
    check(rule, {"path": [str(root / "work" / "a"), str(root / "work" / "b")]})


@pytest.mark.parametrize(
    "path",
    ["{root}/work/../x", "{root}/work-secret/x", "{root}/work/link/x", "/etc/passwd", "a.txt",
     "~/x", "file:///etc/passwd", "", "{root}/work/a\0b"],
)  # fmt: skip
def test_paths_that_leave_the_folder(files, path):
    root, rule = files
    with pytest.raises(Denied):
        check(rule, {"path": path.format(root=root)})


@pytest.mark.parametrize("value", [5, None, {"a": 1}, ["/etc/passwd"]])
def test_odd_path_values_do_not_slip_through(files, value):
    with pytest.raises(Denied):
        check(files[1], {"path": value})


@pytest.fixture
def web(tmp_path):
    text = '[tools.get]\nurls=["url"]\nhosts=["api.example.com", "*.docs.example"]\n'
    return make(tmp_path, text).tools["get"]


@pytest.mark.parametrize(
    "url", ["https://api.example.com/x", "https://API.example.com:443/", "https://a.docs.example"]
)
def test_allowed_addresses(web, url):
    check(web, {"url": url})


@pytest.mark.parametrize(
    "url",
    ["http://api.example.com", "https://evil.com", "https://api.example.com.evil.com",
     "https://api.example.com@evil.com", "https://evil.com\\@api.example.com", "https://docs.example",
     "https://xdocs.example", "https://api.example.com:8443", "https://[::1", "https://169.254.169.254",
     "javascript:alert(1)", " https://evil.com", 5],
)  # fmt: skip
def test_refused_addresses(web, url):
    with pytest.raises(Denied):
        check(web, {"url": url})


def test_patterns_and_length(tmp_path):
    rule = make(tmp_path, '[tools.t]\nmax_length=5\n[tools.t.patterns]\nq="[a-z]+"\n').tools["t"]
    check(rule, {"q": "abc"})
    for bad in ({"q": "abc\n"}, {"q": "a1"}, {"q": 1}, {"other": {"x": ["123456"]}}, []):
        with pytest.raises(Denied):
            check(rule, bad)


@pytest.mark.parametrize(
    "text",
    ["nope=1", "tools=1", "[tools.a]\npath=['x']", "[tools.a]\npaths=['x']",
     "[tools.a]\nhosts=['x']", "[tools.a]\nper_minute=0", "[tools.a]\nper_minute=true",
     "[tools.a]\nsensitive='no'", "[tools.a.patterns]\nq='('", 'on_finding="ignore"',
     "mask_secrets='yes'", "[tools.a", "[tools]\na=1", "[tools.a]\npaths='x'\nroots=['y']"],
)  # fmt: skip
def test_a_wrong_policy_stops_the_start(tmp_path, text):
    with pytest.raises(PolicyError):
        make(tmp_path, text)


def test_the_example_policy_is_valid():
    example = Path(__file__).parent.parent / "examples" / "files-and-mail.toml"
    assert load(example).tools["send_email"].sensitive
