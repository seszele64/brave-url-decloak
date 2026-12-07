import base64

import pytest

from brave_url_decloak import (
    MalformedTokenError,
    UnsupportedVersionError,
    parse_token,
)
from helpers import build_raw_token, encode_token

CANONICAL_RAW = build_raw_token(iat=0x01020304, flags=0x85)
CANONICAL_SID = "AQECAwQFBgcIBAMCAQGqqqqqqqqqqqqqqqqqqqqq"

# 108 decoded bytes -> 144 unpadded base64url characters. Replacing one
# mid-token alphabet character with '+' keeps the string full-length: lenient
# decoders still produce 108 bytes, so only strict base64url alphabet checking
# can reject it.
_FULL_LENGTH_ONE_BAD_ALPHABET = (
    encode_token(build_raw_token())[:60] + "+" + encode_token(build_raw_token())[61:]
)

# A valid 144-character unpadded token with one non-alphabet '*' appended
# (145 characters). The lenient stdlib decoder ignores '*' and still yields the
# original 108 bytes, so a decoder that strips unknown characters before
# length-checking sees a full-length token and must be caught by strict
# base64url alphabet rejection rather than by a decoded-length failure.
_FULL_LENGTH_ONE_BAD_ALPHABET_APPENDED = encode_token(build_raw_token()) + "*"


def test_parse_token_accepts_exactly_108_decoded_bytes():
    raw = build_raw_token()
    assert len(raw) == 108
    parsed = parse_token(encode_token(raw))
    assert parsed.raw == raw


def test_parse_token_rejects_107_decoded_bytes():
    raw = build_raw_token(ciphertext=b"")
    assert len(raw) == 107
    with pytest.raises(MalformedTokenError):
        parse_token(encode_token(raw))


def test_parse_token_does_not_treat_123_as_the_minimum_length():
    raw = build_raw_token(ciphertext=b"\xab" * 3)
    assert len(raw) == 110
    assert parse_token(encode_token(raw)).raw == raw


def test_parse_token_rejects_padded_base64url():
    # 110 bytes is an accepted token length (108 is only a minimum), and 110 % 3 == 2
    # forces base64url to append one '=' pad, so padding is the sole rejection reason.
    raw = build_raw_token(ciphertext=b"\xab" * 3)
    assert len(raw) == 110
    padded = base64.urlsafe_b64encode(raw).decode("ascii")
    assert "=" in padded
    with pytest.raises(MalformedTokenError):
        parse_token(padded)


def test_parse_token_rejects_non_base64url_characters():
    # Behaviour 2: the base64url alphabet is exactly [A-Za-z0-9_-]. Rejecting
    # only a hand-picked blacklist of "obvious" bad characters is not enough:
    # a lenient decoder silently drops any unknown character and still sees the
    # original 108 bytes, so alphabet checks must cover *every* other ASCII
    # character ('.', control characters, etc.), not just '+' '*' '/' '=' '!'.
    alphabet = frozenset(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
    )
    valid = encode_token(build_raw_token())
    assert len(valid) == 144

    for codepoint in range(128):  # full ASCII range
        char = chr(codepoint)
        if char in alphabet:
            continue
        try:
            parse_token(valid + char)
        except MalformedTokenError:
            pass
        else:
            pytest.fail(
                f"parse_token accepted non-base64url ASCII {codepoint} ({char!r}) "
                "appended to an otherwise valid 144-character token"
            )

    # Original short invalid samples, retained.
    for bad in ("not*base64", "abc+def/", "!!!", "a b c", ""):
        with pytest.raises(MalformedTokenError):
            parse_token(bad)

    # Retained discriminating case: '+' substituted midstream, still 144 chars.
    assert len(_FULL_LENGTH_ONE_BAD_ALPHABET) == 144
    assert len(base64.urlsafe_b64decode(_FULL_LENGTH_ONE_BAD_ALPHABET)) == 108
    with pytest.raises(MalformedTokenError):
        parse_token(_FULL_LENGTH_ONE_BAD_ALPHABET)

    # Retained discriminating case: '*' appended, still decodes to 108 bytes
    # under a lenient decoder, so only strict alphabet rejection can catch it.
    assert len(_FULL_LENGTH_ONE_BAD_ALPHABET_APPENDED) == 145
    assert base64.urlsafe_b64decode(_FULL_LENGTH_ONE_BAD_ALPHABET_APPENDED) == build_raw_token()
    with pytest.raises(MalformedTokenError):
        parse_token(_FULL_LENGTH_ONE_BAD_ALPHABET_APPENDED)

    # Retained discriminating case: four appended '.' give 148 characters, so
    # 148 % 4 == 0 and a length % 4 == 1 guard does not trip; '.' is also absent
    # from a hand-picked +/=/ blacklist. A lenient decoder strips all four dots
    # and still returns the original 108 bytes, so only strict rejection of a
    # non-base64url character anywhere in the string can catch this token.
    valid_four_dots = valid + "...."
    assert len(valid_four_dots) == 148
    assert len(build_raw_token()) == 108
    assert base64.urlsafe_b64decode(valid_four_dots) == build_raw_token()
    with pytest.raises(MalformedTokenError):
        parse_token(valid_four_dots)


def test_parse_token_parses_header_field_layout():
    parsed = parse_token(encode_token(CANONICAL_RAW))
    assert parsed.marker == 1
    assert parsed.nonce1 == bytes(range(1, 9))
    assert parsed.iat == 16909060
    assert parsed.version == 1


def test_parse_token_sid_is_first_forty_token_characters():
    parsed = parse_token(encode_token(CANONICAL_RAW))
    assert parsed.sid == CANONICAL_SID
    assert len(parsed.sid) == 40


def test_parse_token_rejects_marker_other_than_one():
    with pytest.raises(MalformedTokenError):
        parse_token(encode_token(build_raw_token(marker=2)))


def test_parse_token_rejects_unsupported_version():
    with pytest.raises(UnsupportedVersionError):
        parse_token(encode_token(build_raw_token(version=2)))


def test_parse_token_rejects_0x40_flag_bit():
    with pytest.raises(MalformedTokenError):
        parse_token(encode_token(build_raw_token(flags=0x40)))
    with pytest.raises(MalformedTokenError):
        parse_token(encode_token(build_raw_token(flags=0xC5)))


@pytest.mark.parametrize(
    "flags, index, https",
    [
        (0x85, 5, True),
        (0x05, 5, False),
        (0x80, 0, True),
        (0x00, 0, False),
        (0x3F, 63, False),
    ],
)
def test_parse_token_low_six_bits_are_index_and_0x80_is_https(flags, index, https):
    parsed = parse_token(encode_token(build_raw_token(flags=flags)))
    assert parsed.flags == flags
    assert parsed.index == index
    assert parsed.https is https


def test_parse_token_ranges_for_nonce_ciphertext_signature_and_signed_payload():
    raw = build_raw_token(iat=7, flags=0x81, ciphertext=b"\xde\xad\xbe\xef")
    parsed = parse_token(encode_token(raw))
    assert parsed.gcm_nonce == bytes(range(0x10, 0x1C))
    assert len(parsed.gcm_nonce) == 12
    assert parsed.ciphertext == b"\xde\xad\xbe\xef"
    assert parsed.signature == b"\xcd" * 64
    assert parsed.signed_payload == raw[:-64]


@pytest.mark.parametrize("iat", [0, 1, 16909060, 2**32 - 1])
@pytest.mark.parametrize("flags", [0x00, 0x05, 0x85, 0xBB])
def test_parse_token_valid_inputs_parse_without_exception(iat, flags):
    raw = build_raw_token(iat=iat, flags=flags)
    parsed = parse_token(encode_token(raw))
    assert parsed.raw == raw
    assert parsed.iat == iat
    assert parsed.index == flags & 0x3F


def test_fail_closed_returns_no_fallback_for_malformed_tokens():
    with pytest.raises(MalformedTokenError):
        parse_token("%%%")
    with pytest.raises(MalformedTokenError):
        parse_token(encode_token(build_raw_token(marker=0)))
