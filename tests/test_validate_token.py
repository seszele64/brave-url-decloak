import pytest

from brave_url_decloak import StaleTokenError, parse_token, validate_token
from helpers import SEVEN_DAYS, build_raw_token, encode_token

NOW = 1_700_000_000


def _parsed_at(iat):
    return parse_token(encode_token(build_raw_token(iat=iat)))


def test_validate_token_accepts_current_token():
    validate_token(_parsed_at(NOW), now=NOW)


def test_validate_token_accepts_token_at_exact_default_age_boundary():
    validate_token(_parsed_at(NOW - SEVEN_DAYS), now=NOW)


def test_validate_token_rejects_token_one_second_past_the_default_boundary():
    with pytest.raises(StaleTokenError):
        validate_token(_parsed_at(NOW - SEVEN_DAYS - 1), now=NOW)


def test_validate_token_default_max_age_is_604800_seconds():
    with pytest.raises(StaleTokenError):
        validate_token(_parsed_at(NOW - 604801), now=NOW)


def test_validate_token_honors_caller_supplied_max_age():
    with pytest.raises(StaleTokenError):
        validate_token(_parsed_at(NOW - 60), now=NOW, max_age_seconds=59)
