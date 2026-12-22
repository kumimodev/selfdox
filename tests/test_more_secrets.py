"""More key formats. Every value is generated at test time from a fixed seed: benign unit-test mocks, never real keys."""

from __future__ import annotations

import random
import string

import pytest

from selfdox.secrets import find_secrets

RNG = random.Random(20261222)


def mock(alphabet: str, n: int) -> str:
    return "".join(RNG.choice(alphabet) for _ in range(n))


ALNUM = string.ascii_letters + string.digits
HEX = "0123456789abcdef"
UPPER = string.ascii_uppercase + string.digits

CASES = [
    ("secret-google-oauth-secret", "GOCSPX-" + mock(ALNUM, 28)),
    ("secret-shopify-token", "shpat_" + mock(HEX, 32)),
    ("secret-groq-key", "gsk_" + mock(ALNUM, 52)),
    ("secret-xai-key", "xai-" + mock(ALNUM, 80)),
    ("secret-replicate-token", "r8_" + mock(ALNUM, 37)),
    ("secret-linear-key", "lin_api_" + mock(ALNUM, 40)),
    ("secret-doppler-token", "dp.st." + mock(ALNUM, 43)),
    ("secret-postman-key", "PMAK-" + mock(HEX, 24) + "-" + mock(HEX, 34)),
    ("secret-grafana-token", "glsa_" + mock(ALNUM, 32) + "_" + mock(HEX, 8)),
    ("secret-mapbox-secret", "sk.eyJ" + mock(ALNUM, 60) + "." + mock(ALNUM, 22)),
    ("secret-age-key", "AGE-SECRET-KEY-1" + mock(UPPER, 58)),
]


@pytest.mark.parametrize(("rule", "value"), CASES)
def test_each_new_key_format_is_found(rule: str, value: str) -> None:
    found = list(find_secrets(f'KEY = "{value}"'))
    assert [(m.rule.rule_id, m.value) for m in found] == [(rule, value)]


@pytest.mark.parametrize("line", [
    "GOCSPX-your-client-secret-here",
    "gsk_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "lin_api_" + "example" * 6,
    "the shpat_ prefix is used for Admin API tokens",
    "AGE-SECRET-KEY-1...",
])
def test_placeholders_and_prose_are_not_keys(line: str) -> None:
    assert list(find_secrets(line)) == []


def test_whole_private_key_is_masked_to_its_header() -> None:
    """Benign unit-test mock key body (random letters, not a real key)."""
    from selfdox.oss_runners import _gitleaks_finding
    from selfdox.secrets import mask

    body = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCmockmockmock"
    key = f"-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----"
    assert mask(key) == "-----BEGIN PRIVATE KEY----- ********"
    assert mask("-----BEGIN RSA PRIVATE KEY-----") == "-----BEGIN RSA PRIVATE KEY-----"
    finding = _gitleaks_finding({"RuleID": "private-key", "Secret": key, "Match": key,
                                 "Description": "Identified a Private Key"}, "k.pem", "error")
    for text in (finding.message, finding.snippet):
        assert body[:20] not in text and "BEGIN PRIVATE KEY" in text
