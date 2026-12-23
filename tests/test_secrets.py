import pytest

from hares.secrets import mask_text, mask_value

# Assembled at run time, so that secret scanners do not flag this file.
SAMPLES = {
    "aws-key": "AKIA" + "ABCDEFGHIJKLMNOP",
    "github-token": "ghp_" + "a1B2" * 9,
    "slack-token": "xoxb-" + "123456789012-abcdef",
    "api-key": "sk-" + "proj-" + "a1b2c3d4" * 4,
    "google-key": "AIza" + "a" * 35,
    "stripe-key": "sk_live_" + "a1" * 12,
    "jwt": "eyJ" + "a" * 10 + ".eyJ" + "b" * 10 + "." + "c" * 12,
    "private-key": "-----BEGIN RSA " + "PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----",
}


@pytest.mark.parametrize("kind", SAMPLES)
def test_credentials_are_removed(kind):
    text, kinds = mask_text(f"before {SAMPLES[kind]} after")
    assert kind in kinds
    assert SAMPLES[kind] not in text
    assert text.startswith("before") and text.endswith("after")


def test_unfinished_private_key_is_removed_to_the_end():
    text, _ = mask_text("x -----BEGIN " + "PRIVATE KEY-----\nabcdef")
    assert "abcdef" not in text


def test_assignments_and_urls():
    assert "hunter2hunter2" not in mask_text("DB_PASSWORD=hunter2hunter2")[0]
    assert "s3cret" not in mask_text("postgres://admin:s3cret@db/app")[0]


@pytest.mark.parametrize(
    "text",
    ["token: a word", "The password is required", "https://example.com/a@b", "sk-short",
     "secret = os.environ", "max_tokens = 4096", "commit 3d3c42e5aac5ba805825da76410c181273ba90b1"],
)  # fmt: skip
def test_ordinary_text_is_kept(text):
    assert mask_text(text) == (text, [])


def test_nested_values_and_keys():
    value = {SAMPLES["aws-key"]: [1, None, {"a": SAMPLES["jwt"]}]}
    clean, kinds = mask_value(value)
    assert set(kinds) == {"aws-key", "jwt"}
    assert SAMPLES["jwt"] not in str(clean) and SAMPLES["aws-key"] not in str(clean)
