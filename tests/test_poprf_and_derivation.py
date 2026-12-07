from dataclasses import fields

import pytest

from brave_url_decloak import (
    DerivationInputs,
    PoprfRequest,
    PoprfResponse,
    poprf_evaluate,
    request_derivation_inputs,
)


def test_poprf_evaluate_always_raises_not_implemented():
    request = PoprfRequest(sid="sid-value", blinded_element=b"\x01\x02")
    with pytest.raises(NotImplementedError):
        poprf_evaluate(request)


def test_poprf_request_and_response_have_observed_single_element_shapes():
    assert {f.name for f in fields(PoprfRequest)} == {"sid", "blinded_element"}
    assert {f.name for f in fields(PoprfResponse)} == {"evaluated_element", "proof"}


def test_request_derivation_inputs_exposes_sid_info_and_decimal_index():
    result = request_derivation_inputs(sid="sid-value", info=b"\xaa", index=5)
    assert isinstance(result, DerivationInputs)
    assert result.sid == "sid-value"
    assert result.info == b"\xaa"
    assert result.index == 5


def test_request_derivation_inputs_builds_no_api_request():
    names = {f.name for f in fields(DerivationInputs)}
    assert names == {"sid", "info", "index"}
    assert "blinded_element" not in names
    assert "url" not in names
    assert "endpoint" not in names
