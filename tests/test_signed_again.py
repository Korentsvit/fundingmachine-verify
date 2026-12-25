"""A document signed more than once: a certificate is about its own sign event, and says which signature that is."""

import copy
import json
from pathlib import Path

from fmverify import certificate, record_certificate
from fmverify.verdict import Outcome, Status

FIX = Path(__file__).resolve().parent.parent / "fixtures"


def load(case, name):
    return (FIX / case / name).read_bytes()


def ledger(events, case="certificate/v01-signed-again-later"):
    v = certificate.verify(load(case, "certificate.json"), events=events)
    return v, {c.id: c for c in v.checks}


def test_the_verdict_names_the_signature_and_the_events_it_does_not_cover():
    events = json.loads(load("certificate/v01-signed-again-later", "events.json"))["events"]
    v, c = ledger(events)
    assert c["certificate.versions"].status is Status.INFO and c["certificate.versions"].data == {"signature": 1, "signatures": 2}
    assert "This is signature 1 of 2 in the events given" in v.statement
    seq = json.loads(load("certificate/v01-signed-again-later", "certificate.json"))["credentialSubject"]["signed"]["seq"]
    alone = [e for e in events if e["seq"] <= seq]
    v, c = ledger(alone)
    assert "certificate.versions" not in c and "signature 1" not in v.statement


def test_later_events_that_do_not_hold_are_named_and_count_against_nothing():
    events = json.loads(load("certificate/v01-signed-again-later", "events.json"))["events"]
    broken = copy.deepcopy(events)
    broken[-1]["ts"] = "2020-01-01T00:00:00.000Z"
    outcome = ledger(events)[0].outcome
    for given in (broken, events + [5, None, {}]):
        v, c = ledger(given)
        assert v.outcome is outcome and c["certificate.versions"].data["signatures"] is None
        assert "do not follow the event contract" in c["certificate.versions"].reasons[0]


def test_a_record_certificate_is_checked_to_its_head_when_the_record_went_on():
    case = "record-certificate/signed-again-later"
    raw, sig = load(case, "certificate.json"), load(case, "certificate.sig")
    events = json.loads(load(case, "events.json"))["events"]
    head = json.loads(raw)["record"]["events"]
    c = {x.id: x for x in record_certificate.verify(raw, sig, events=events).checks}
    assert c["record_certificate.chain"].status is Status.PASS and c["record_certificate.versions"].status is Status.INFO
    assert "signed again at event" in c["record_certificate.versions"].reasons[0]
    c = {x.id: x for x in record_certificate.verify(raw, sig, events=events[:head]).checks}
    assert "record_certificate.versions" not in c
    swapped = copy.deepcopy(events)
    swapped[head - 1]["ts"] = "2030-01-01T00:00:00.000Z"
    v = record_certificate.verify(raw, sig, events=swapped)
    assert v.outcome is Outcome.INVALID and not any(x.id == "record_certificate.versions" for x in v.checks)
