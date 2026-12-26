"""What a signer executed to sign (ledger-event/v0.3), and events served with an actor's id withheld."""
import copy
import json
import sys
from pathlib import Path

import pytest

from fmverify import certificate, ledger_events, signing_authn
from fmverify.verdict import Outcome, Status

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import chain_fixtures  # noqa: E402

PAGE = ROOT / "tools" / "pyodide" / "page" / "passkey"


def chain(name: str) -> list:
    return json.loads((ROOT / "fixtures" / "chain" / name / "events.json").read_text(encoding="utf-8"))["events"]


def verdict(events: list):
    v = certificate.verify((PAGE / "certificate.json").read_bytes(), events=events)
    return v, {c.id: c for c in v.checks}


def page_events() -> list:
    return json.loads((PAGE / "events.json").read_text(encoding="utf-8"))["events"]


def test_a_passkeys_signature_is_checked_and_what_it_does_not_show_is_said():
    v, by = verdict(page_events())
    signing = by["certificate.signing"]
    assert v.outcome is Outcome.VALID and signing.status is Status.PASS
    assert signing.data == {"components": ["passkey", "user_verification"], "passkey": True, "origin": "https://sign.company.example"}
    assert "does not show which person holds the passkey" in signing.reasons[-1]


def test_components_without_a_passkey_are_only_reported():
    sign = chain("v03-signing-valid")[2]
    said = certificate._signing(sign)
    assert said.status is Status.INFO and said.data["passkey"] is False and "that program's word" in said.reasons[0]


def test_every_byte_the_passkey_signed_counts():
    """Any change to the event, the authenticator's data or the browser's, re-signed with the session's own key, is found."""
    events = chain("v03-signing-valid")
    at = 7
    key = chain_fixtures.v03_chain().sessions["s2"][1]
    evidence = events[at]["payload"]["authn"]["evidence"]
    changes = [("ts", "2026-10-16T09:00:00.000Z"), ("actor", {"kind": "human", "id": "person:other"})]
    altered = [{**events[at], k: x} for k, x in changes]
    for k in ("authenticator_data", "client_data", "signature", "public_key"):
        raw = bytearray(signing_authn.b64url_decode(evidence[k]))
        for i in range(len(raw)):
            changed = bytes(raw[:i]) + bytes([raw[i] ^ 1]) + bytes(raw[i + 1:])
            altered.append({**events[at], "payload": {**events[at]["payload"], "authn": {
                **events[at]["payload"]["authn"], "evidence": {**evidence, k: signing_authn.b64url_encode(changed)}}}})
    for ev in altered:
        r = ledger_events.validate_chain([*events[:at], chain_fixtures.sign_event(copy.deepcopy(ev), key)])
        assert (r.ok, r.index, r.code) == (False, at, "signing_evidence_invalid"), r.message


@pytest.mark.parametrize("origin,site,holds", [
    ("https://sign.company.example", "sign.company.example", True), ("https://sign.company.example:8443", "company.example", True),
    ("http://localhost:3000", "localhost", True), ("https://sign.company.example", "other.example", False),
    ("https://evilcompany.example", "company.example", False), ("https://company.example.evil.example", "company.example", False),
    ("https://company.example/", "company.example", False), ("https://company.example:443", "company.example", False),
    ("https://Company.example", "company.example", False), ("https://a@company.example", "company.example", False),
    ("https://company.example\n", "company.example", False), ("company.example", "company.example", False), ("null", "null", False), (None, "", False), (7, "7", False)])
def test_a_passkey_belongs_to_the_site_or_to_a_domain_above_it(origin, site, holds):
    assert signing_authn._of_site(signing_authn.sha256(site.encode()), origin) is holds


def test_nothing_recorded_is_said_and_counts_for_nothing():
    said = certificate._signing(chain("v03-signing-valid")[6])
    assert said.status is Status.INFO and "does not say how" in said.summary and not said.data["components"]


@pytest.mark.parametrize("client", [b"[" * 2000, b"null" + b" " * 40, b"\xff" * 40, b'{"type":NaN}' + b" " * 40, b'"' + b"a" * 40 + b'"'])
def test_client_data_that_is_no_object_is_refused_and_never_an_error(client):
    assert signing_authn.client_data({"client_data": signing_authn.b64url_encode(client)}) is None


def test_a_byte_order_mark_before_client_data_is_stripped():
    assert signing_authn.client_data({"client_data": signing_authn.b64url_encode(b'\xef\xbb\xbf{"type":"webauthn.get"}')}) == {"type": "webauthn.get"}


def test_a_person_counts_as_signed_in_only_in_that_session_and_only_themselves():
    w = chain_fixtures.v03_chain()
    events, keys = w.events, {sid: k for sid, k in w.sessions.values()}
    other = chain_fixtures._changed(events, keys, 3, {"actor": {"kind": "human", "id": "person:other"}})
    r = ledger_events.validate_chain(other)
    assert (r.index, r.code) == (3, "signing_components_missing")


def withheld(events: list, *at: int) -> list:
    return [chain_fixtures.withhold(e) if i in at else e for i, e in enumerate(events)]


def test_a_withheld_actor_is_neither_passed_nor_called_altered():
    v, by = verdict(withheld(page_events(), 1, 2))
    assert v.outcome is Outcome.INDETERMINATE and by["certificate.chain"].status is Status.NOT_CHECKED
    assert "rests on the ledger's word" in by["certificate.chain"].reasons[0]
    assert "the passkey's signature at seq 3 could not be compared with its event" in by["certificate.chain"].reasons[0]
    assert not any(c.status is Status.FAIL for c in v.checks)
    assert "certificate.signing" not in by  # what is shown of a withheld event is not tied to its hash


def test_withholding_does_not_hide_a_change():
    """Whoever alters a shown part and claims the event is withheld gets no pass, and a wrong chain is still wrong."""
    events = page_events()
    kept = withheld(events, 1)
    kept[1]["payload"] = {"length": 30}
    v, _ = verdict(kept)
    assert v.outcome is not Outcome.VALID
    v, by = verdict(withheld(chain("v03-signing-valid")[:3], 1))
    assert v.outcome is Outcome.INVALID and by["certificate.chain"].status is Status.FAIL


@pytest.mark.parametrize("members", [["type"], ["actor.id", "payload.to"]])
def test_a_part_withheld_in_a_place_not_known_is_not_read_and_the_reason_is_right(members):
    events = withheld(page_events(), 1)
    events[1]["withheld"]["members"] = members
    r = ledger_events.validate_chain(events)
    assert not r.ok and r.unread == "the event at seq 2 has something withheld in a place this verifier does not know"
    v = ledger_events.verify(events)
    said = json.dumps(v.to_dict())
    assert v.outcome is Outcome.INDETERMINATE and "in a place this verifier does not know" in v.statement and "contract version" not in said


@pytest.mark.parametrize("members", [[], None, "actor.id", ["payload.accepted_by"], ["actor.id", "payload.accepted_by"], ["actor.id", "actor.id"], [1]])
def test_the_places_named_are_exactly_where_marks_stand(members):
    events = withheld(page_events(), 1)
    events[1]["withheld"]["members"] = members
    r = ledger_events.validate_chain(events)
    assert (r.ok, r.code, r.unread) == (False, "schema", None)


def test_who_accepted_a_tools_text_can_be_withheld_too():
    events = chain("v02-reasons-valid")
    at = next(i for i, e in enumerate(events) if e["type"] == "tool.edit")
    r = ledger_events.validate_chain(withheld(events, at))
    assert (r.code, r.state.withheld, r.head) == ("withheld", [at + 1], ledger_events.validate_chain(events).head)
    both = copy.deepcopy(withheld(events, at))
    both[at]["actor"]["id"] = "withheld:2"
    assert ledger_events.validate_chain(both).code == "schema"  # a mark whose place is not named
    both[at]["withheld"]["members"] = ["actor.id", "payload.accepted_by"]
    assert ledger_events.validate_chain(both).code == "withheld"


def test_later_events_that_are_withheld_or_unread_do_not_break_the_certificate():
    events = page_events()
    later = {**copy.deepcopy(events[1]), "contract": "ledger-event/v0.99", "seq": 4}
    v, by = verdict([*events, later])
    assert v.outcome is Outcome.VALID and "could not be checked in full" in by["certificate.versions"].reasons[0]


def test_a_record_certificate_over_events_it_cannot_read_in_full_is_not_called_wrong():
    from fmverify import record_certificate

    d = ROOT / "fixtures" / "record-certificate" / "valid-with-chain"
    events = json.loads((d / "events.json").read_text(encoding="utf-8"))["events"]

    def check(given):
        v = record_certificate.verify((d / "certificate.json").read_bytes(), (d / "certificate.sig").read_bytes(), events=given)
        return next(c for c in v.checks if c.id == "record_certificate.chain")

    assert check(events).status is Status.PASS
    assert check(withheld(events, 1)).status is Status.NOT_CHECKED
    unread = [{**events[0], "contract": "ledger-event/v0.99"}, *events[1:]]
    assert check(unread).status is Status.NOT_CHECKED
    assert check([*withheld(events, 1)[:2]]).status is Status.FAIL
