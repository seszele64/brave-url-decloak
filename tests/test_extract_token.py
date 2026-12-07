import pytest

from brave_url_decloak import extract_token
from helpers import build_raw_token, encode_token

TOKEN = encode_token(build_raw_token(iat=16909060, flags=0x85))


def test_extract_token_returns_only_token_from_raw_form():
    url = "https://search.brave.com/go/v1/" + TOKEN
    assert extract_token(url) == TOKEN


def test_extract_token_returns_only_token_from_client_form():
    url = "https://search.brave.com/go/v1#" + TOKEN
    assert extract_token(url) == TOKEN


def test_extract_token_does_not_produce_or_rewrite_to_a_clean_url():
    result = extract_token("https://search.brave.com/go/v1#" + TOKEN)
    assert "search.brave.com" not in result
    assert not result.startswith("https://")
    assert not result.startswith("http://")


@pytest.mark.parametrize(
    "url",
    [
        "https://search.brave.com/",
        "https://example.com/path?x=1",
        "https://search.brave.com/go/v2/" + TOKEN,
        "",
    ],
)
def test_extract_token_returns_none_without_cloak_marker(url):
    assert extract_token(url) is None
