"""Offline contract tests for the observe CLI: argument handling and event filtering.

Source of truth: CONTRACT.observe-cli.md. No browser, no network, no Playwright.
"""

import pytest

from brave_url_decloak.observe import (
    CliArgs,
    CliInputError,
    NavEvent,
    normalize_cloak_url,
    parse_cli_args,
    select_external_url,
)

ORIGIN = "https://search.brave.com"
REL_RAW = "/go/v1/TOKEN"
REL_HASH = "/go/v1#TOKEN"
ABS_RAW = ORIGIN + REL_RAW
ABS_HASH = ORIGIN + REL_HASH


def _event(url, *, page_id="p", frame_is_main=True):
    return NavEvent(page_id=page_id, frame_is_main=frame_is_main, url=url)


# --- Behaviour 1: accepted forms, normalization, defaults -------------------


def test_parse_cli_args_defaults_timeout_to_120_for_absolute_raw_url():
    assert parse_cli_args((ABS_RAW,)) == CliArgs((ABS_RAW,), 120)


def test_parse_cli_args_normalizes_relative_raw_url_to_fixed_origin():
    assert parse_cli_args((REL_RAW,)) == CliArgs((ABS_RAW,), 120)


def test_parse_cli_args_normalizes_relative_hash_url_to_fixed_origin():
    assert parse_cli_args((REL_HASH,)) == CliArgs((ABS_HASH,), 120)


def test_parse_cli_args_accepts_absolute_hash_url_unchanged():
    assert parse_cli_args((ABS_HASH,)) == CliArgs((ABS_HASH,), 120)


def test_parse_cli_args_accepts_three_urls_in_input_order():
    argv = ("/go/v1/A", "/go/v1#B", "https://search.brave.com/go/v1/C")
    expected = (
        "https://search.brave.com/go/v1/A",
        "https://search.brave.com/go/v1#B",
        "https://search.brave.com/go/v1/C",
    )
    assert parse_cli_args(argv) == CliArgs(expected, 120)


@pytest.mark.parametrize("token", ["TOKEN", "a1b2", "xyz_9"])
def test_normalize_cloak_url_round_trips_relative_and_absolute_forms(token):
    absolute = f"{ORIGIN}/go/v1/{token}"
    assert normalize_cloak_url(f"/go/v1/{token}") == absolute
    assert normalize_cloak_url(absolute) == absolute


# --- Behaviour 1: invalid host / scheme / path / token ---------------------


@pytest.mark.parametrize(
    "raw",
    [
        "https://evil.example/go/v1/TOKEN",
        "https://search.brave.com.evil.example/go/v1/TOKEN",
    ],
)
def test_normalize_cloak_url_rejects_any_other_host(raw):
    with pytest.raises(CliInputError):
        normalize_cloak_url(raw)


@pytest.mark.parametrize(
    "raw",
    [
        "http://search.brave.com/go/v1/TOKEN",
        "ftp://search.brave.com/go/v1/TOKEN",
    ],
)
def test_normalize_cloak_url_rejects_non_https_scheme(raw):
    with pytest.raises(CliInputError):
        normalize_cloak_url(raw)


@pytest.mark.parametrize(
    "raw",
    [
        "https://search.brave.com/other/TOKEN",
        "https://search.brave.com/go/v2/TOKEN",
        "https://search.brave.com/go/v1/extra/TOKEN",
    ],
)
def test_normalize_cloak_url_rejects_other_paths(raw):
    with pytest.raises(CliInputError):
        normalize_cloak_url(raw)


@pytest.mark.parametrize(
    "raw",
    [
        "/go/v2#TOKEN",
        "https://search.brave.com/go/v2#TOKEN",
        "/other/v1#TOKEN",
        "https://search.brave.com/other/v1#TOKEN",
    ],
)
def test_normalize_cloak_url_rejects_other_paths_in_hash_form(raw):
    # The hash form is accepted only at /go/v1#<token>; a wrong path segment
    # is rejected in hash form exactly as it is in the raw slash form.
    with pytest.raises(CliInputError):
        normalize_cloak_url(raw)


@pytest.mark.parametrize("raw", ["/go/v1/", "/go/v1#", "https://search.brave.com/go/v1/"])
def test_normalize_cloak_url_rejects_empty_token(raw):
    with pytest.raises(CliInputError):
        normalize_cloak_url(raw)


def test_parse_cli_args_rejects_zero_urls():
    with pytest.raises(CliInputError):
        parse_cli_args(())


def test_parse_cli_args_rejects_more_than_three_urls():
    with pytest.raises(CliInputError):
        parse_cli_args((REL_RAW, REL_RAW, REL_RAW, REL_RAW))


@pytest.mark.parametrize("value", ["0", "601", "-1", "6000"])
def test_parse_cli_args_rejects_timeout_outside_1_to_600(value):
    with pytest.raises(CliInputError):
        parse_cli_args((REL_RAW, "--timeout", value))


@pytest.mark.parametrize("value", ["1", "600"])
def test_parse_cli_args_accepts_timeout_range_boundaries(value):
    assert parse_cli_args((REL_RAW, "--timeout", value)) == CliArgs(
        (ABS_RAW,), int(value)
    )


@pytest.mark.parametrize(
    "argv",
    [
        (REL_RAW, "--timeout"),
        (REL_RAW, "--timeout", "abc"),
        (REL_RAW, "--bogus"),
        ("not-a-url",),
        ("search.brave.com/go/v1/TOKEN",),
        ("//search.brave.com/go/v1/TOKEN",),
    ],
)
def test_parse_cli_args_rejects_malformed_arguments(argv):
    with pytest.raises(CliInputError):
        parse_cli_args(argv)


# --- Behaviour 4: user-driven main-frame external navigation filter --------


def test_select_external_url_returns_qualifying_main_frame_url():
    assert select_external_url([_event("https://example.org/final")]) == (
        "https://example.org/final"
    )


def test_select_external_url_ignores_same_host_navigation():
    assert select_external_url([_event("https://search.brave.com/elsewhere")]) is None


@pytest.mark.parametrize(
    "url",
    [
        "https://search.brave.com.evil.example/final",
    ],
)
def test_select_external_url_treats_lookalike_host_as_external(url):
    # Only the exact host search.brave.com is the same host; a hostname that
    # merely embeds that string under another registrable domain is external.
    assert select_external_url([_event(url)]) == url


def test_select_external_url_ignores_the_cloak_url_itself():
    assert select_external_url([_event(ABS_RAW)]) is None


def test_select_external_url_ignores_initial_cloak_page_load_events():
    # NavEvents recorded before the wait begins are the initial cloak-page
    # load (raw/hash cloak URL and about:blank) and are ignored entirely.
    assert select_external_url([_event(ABS_RAW), _event(ABS_HASH), _event("about:blank")]) is None


def test_select_external_url_ignores_about_blank():
    assert select_external_url([_event("about:blank")]) is None


def test_select_external_url_ignores_subframe_navigation():
    event = _event("https://example.org/final", frame_is_main=False)
    assert select_external_url([event]) is None


def test_select_external_url_counts_popup_page_navigation():
    event = _event("https://example.org/popup", page_id="popup-1")
    assert select_external_url([event]) == "https://example.org/popup"


def test_select_external_url_returns_no_events_result():
    assert select_external_url([]) is None


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "data:text/html,x",
        "chrome://settings",
        "example.org/final",
        "//example.org/final",
    ],
)
def test_select_external_url_ignores_urls_without_http_https_scheme(url):
    assert select_external_url([_event(url)]) is None


@pytest.mark.parametrize("url", ["http://example.org/", "https://example.org/"])
def test_select_external_url_accepts_http_and_https(url):
    assert select_external_url([_event(url)]) == url


def test_select_external_url_returns_last_qualifying_event():
    events = [
        _event("https://a.example/"),
        _event("https://b.example/final"),
        _event("about:blank"),
    ]
    assert select_external_url(events) == "https://b.example/final"


@pytest.mark.parametrize(
    "noise",
    [
        _event("https://search.brave.com/elsewhere"),
        _event("about:blank", page_id="popup-1"),
        _event("https://example.org/subframe", frame_is_main=False),
        _event("file:///tmp/x"),
        _event("https://search.brave.com/go/v1/TOKEN"),
    ],
)
def test_nonqualifying_events_never_change_the_selected_url(noise):
    final = "https://example.org/final"
    assert select_external_url([_event(final), noise]) == final
    assert select_external_url([noise, _event(final)]) == final
