"""The rules of a key handover one by one (src/fmverify/key_handover.py): whatever the certificate holds there, the
answer is a reason in words and never an error."""

import copy
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from fmverify import certificate, key_handover
from fmverify.base58 import did_key_ed25519
from fmverify.hashes import sha256
from fmverify.verdict import Outcome

CASE = Path(__file__).resolve().parent.parent / "fixtures/certificate/cert-v0.3-one-handover/certificate.json"


def _given():
    cert = json.loads(CASE.read_text(encoding="utf-8"))
    s = cert["credentialSubject"]
    return copy.deepcopy(s["key_handover"]), s["ledger_root"]["record"], did_key_ed25519(cert["issuer"]["id"]), cert["validFrom"]


def _follow(handover, record=None, issued=None):
    _, rec, issuer, at = _given()
    return key_handover.follow(handover, record or rec, issuer, issued or at, certificate._ed25519_verify)


def test_the_handover_as_issued():
    got = _follow(_given()[0])
    assert got.problem is None and [set(k) for k in got.keys] == [{"did", "key_id", "handed_over_at", "compromised_at"}]


BAD = [None, [], "x", 5, True, {}, {"a": 1}, "2026-10-16T09:05:00Z", "2026-13-16T09:05:00.000Z", "AAAA", "=" * 43]


@pytest.mark.parametrize("path", [(), ("root_public_key",), ("events",), ("events", 0), ("events", 0, "statement"), ("events", 0, "sig"),
                                  ("events", 0, "signer_compromised_at"),
                                  *(("events", 0, "statement", k) for k in sorted(key_handover.STATEMENT))])
def test_any_other_value_is_a_reason_and_no_error(path):
    for bad in BAD:
        if path == ("events", 0, "signer_compromised_at") and bad is None:
            continue
        whole = {"x": _given()[0]}
        at = whole
        for k in ("x", *path)[:-1]:
            at = at[k]
        at[("x", *path)[-1]] = bad
        assert _follow(whole["x"]).problem, (path, bad)


def test_a_member_nobody_defined_is_refused():
    h = _given()[0]
    h["events"][0]["note"] = "x"
    assert "not exactly" in _follow(h).problem


def test_a_leak_after_the_handover_leaves_it_standing_and_is_named():
    h = _given()[0]
    h["events"][0]["signer_compromised_at"] = "2026-10-16T09:05:00.001Z"
    got = _follow(h)
    assert got.problem is None and "a leak of it was recorded later" in key_handover.note(got, "x").reasons[0]


def test_a_key_that_comes_back_and_a_chain_without_end_are_refused():
    import make_fixtures

    first, second = (Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32) for n in (1, 2))
    _, rec, _, _ = _given()
    raw = [k.public_key().public_bytes_raw() for k in (first, second)]
    rec = {**rec, "key_id": sha256(raw[0]).hex()}

    def follow(keys):
        times = [f"2026-10-17T{n // 60:02}:{n % 60:02}:00.000Z" for n in range(len(keys) - 1)]
        given = make_fixtures.handover(keys, times, rec["tenant_id"])
        return key_handover.follow(given, rec, keys[-1].public_key().public_bytes_raw(), "2026-10-18T00:00:00.000Z", certificate._ed25519_verify).problem

    many = [Ed25519PrivateKey.from_private_bytes(n.to_bytes(32, "big")) for n in range(1, key_handover.MOST + 3)]
    many[0] = first
    assert follow([first, second]) is None and follow(many[:-1]) is None
    assert "brings back a key" in follow([first, second, first, second])
    assert f"more than the {key_handover.MOST}" in follow(many)


def test_what_only_the_ledger_can_say_is_in_the_verdict():
    """A thief of an earlier key can sign a handover to a key of their own with an earlier time. No rule can see that, so
    the verdict says what it relies on and names every key to ask about."""
    v = certificate.verify(CASE.read_bytes())
    c = next(c for c in v.checks if c.id == "certificate.key_handover")
    assert v.outcome is not Outcome.INVALID and "its signer's own word" in c.relies_on[0] and "only the ledger can say" in c.reasons[-1]
    assert c.relies_on[0] in v.relies_on
    # And in the answer's own first lines, when it is valid: the not yet anchored case needs no headers to be so.
    young = certificate.verify((CASE.parent.parent / "cert-v0.3-not-anchored-yet/certificate.json").read_bytes())
    assert young.outcome is Outcome.VALID and key_handover.RELIANCE in young.statement
