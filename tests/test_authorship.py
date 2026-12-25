"""The full authorship map beside a certificate (src/fmverify/authorship.py)."""

import copy
import json
import sys
from pathlib import Path

import pytest

from fmverify import authorship, certificate, jcs
from fmverify.api import verify as api_verify
from fmverify.hashes import sha256
from fmverify.verdict import Status

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import pdf_fixtures  # noqa: E402
CASE = ROOT / "fixtures" / "certificate" / "authorship-map-valid"
LIVE = ROOT / "verdicts" / "certificates" / "2026-12-25T0302Z"
AMAP = json.loads((CASE / "authorship.json").read_text(encoding="utf-8"))
SUBJ = json.loads((CASE / "certificate.json").read_text(encoding="utf-8"))["credentialSubject"]
TEXT = (CASE / "exported.txt").read_bytes()


def by_id(v):
    return {c.id: c for c in v.checks}


def test_the_parts_cover_every_character_but_the_line_feeds_and_give_the_certified_counts():
    c = authorship.check_text(AMAP, TEXT, SUBJ)
    assert c.status is Status.PASS and not c.required
    text, counts = TEXT.decode(), dict.fromkeys(certificate.ORIGINS, 0)
    held = set()
    for p in c.data["parts"]:
        counts[p["origin"]] += p["end"] - p["start"]
        held |= set(range(p["start"], p["end"]))
    assert counts == SUBJ["authorship"]["document"]["counts"]
    assert [text[i] for i in sorted(set(range(len(text))) - held)] == ["\n"] * (len(AMAP["statements"]) - 1)
    assert text.count("\n") >= len(AMAP["statements"]), "no line break inside a statement, so nothing shows the text is read by length"


def by(media_type="text/plain", *clients):
    sessions = [{"client": {"name": c}} for c in clients or ("capture-writer",)]
    return {"document": {"media_type": media_type}, "chain": {"sessions": sessions}}


@pytest.mark.parametrize("data, subj, why", [
    (None, by(), "no certified document"), (TEXT, by("application/pdf"), "only a text/plain"), (TEXT, by(None), "only a text/plain"),
    (TEXT, by("text/plain", "certify-web"), "written with certify-web"), (TEXT, by("text/plain", "capture-word", "certify-web"), "certify-web"),
    (TEXT, {"document": {"media_type": "text/plain"}}, "no named client"),
    (b"\xff" + TEXT, by(), "not UTF-8"), (b"\xef\xbb\xbf" + TEXT, by(), "do not fit"), (TEXT + b"x", by(), "do not fit"),
    (TEXT + b"\n", by(), "do not fit"), (b"x" + TEXT, by(), "do not fit"), (TEXT[:-2], by(), "do not fit"),
    (TEXT.replace(b"\n", b"\r\n"), by(), "do not fit")])
def test_a_document_written_any_other_way_is_not_marked(data, subj, why):
    c = authorship.check_text(AMAP, data, subj)
    assert c.status is Status.NOT_CHECKED and not c.required and why in c.reasons[0]


def test_lengths_are_code_points():
    wide = ("\U0001d54f" + TEXT.decode()[1:]).encode()
    assert authorship.check_text(AMAP, wide, by("text/plain", "capture-word", "capture-gdocs")).status is Status.PASS


@pytest.mark.parametrize("change", [
    lambda m: m["statements"][0].update(length=m["statements"][0]["length"] + 1),
    lambda m: m["statements"][0]["runs"][0].update(length=-1), lambda m: m["statements"][0]["runs"][0].update(length=True),
    lambda m: m["statements"][0]["runs"][0].update(origin="human"), lambda m: m.update(statements=None), lambda m: m.pop("fidelity"),
    lambda m: m["activity"].update(deleted=m["activity"]["deleted"] + 1), lambda m: m["sections"].reverse(), lambda m: m.update(statements=[])])
def test_a_map_the_issuer_signed_that_does_not_hold_fails(change):
    m = copy.deepcopy(AMAP)
    change(m)
    subj = copy.deepcopy(SUBJ)
    subj["authorship"]["map_sha256"] = sha256(jcs.dumps(m)).hex()
    check, held = authorship.check_file(json.dumps(m).encode(), subj)
    assert check.status is Status.FAIL and held is None


@pytest.mark.parametrize("raw", [b"", b"[]", b"not json", b"\xff\xfe", b'{"a":1,"a":2}', b"[" * 100000])
def test_a_file_that_is_no_map_fails_and_never_raises(raw):
    check, held = authorship.check_file(raw, SUBJ)
    assert check.status is Status.FAIL and held is None


def test_an_unknown_map_version_is_not_verified():
    m = {**AMAP, "contract": "authorship-map/v9"}
    subj = {**SUBJ, "authorship": {**SUBJ["authorship"], "map_sha256": sha256(jcs.dumps(m)).hex()}}
    check, held = authorship.check_file(json.dumps(m).encode(), subj)
    assert check.status is Status.NOT_CHECKED and check.required and held is None


def test_a_certify_page_certificate_is_valid_and_its_text_not_marked():
    events = json.loads((LIVE / "events.json").read_text(encoding="utf-8"))
    events = events["events"] if isinstance(events, dict) else events
    c = by_id(certificate.verify((LIVE / "certificate.json").read_bytes(), (LIVE / "document.txt").read_bytes(), events=events))
    assert c["certificate.authorship_map"].status is Status.PASS
    assert "certificate.authorship_text" not in c


def test_nothing_is_marked_unless_the_signature_and_the_document_hold():
    raw = (CASE / "certificate.json").read_bytes()
    amap = (CASE / "authorship.json").read_bytes()
    assert "certificate.authorship_text" in by_id(certificate.verify(raw, TEXT, authorship_file=amap))
    assert "certificate.authorship_text" not in by_id(certificate.verify(raw, TEXT.replace(b"words", b"sword", 1), authorship_file=amap))
    forged = raw.replace(b"Provenance Ledger", b"Provenance ledger", 1)
    assert "certificate.authorship_text" not in by_id(certificate.verify(forged, TEXT, authorship_file=amap))


def test_a_pdf_may_carry_the_map_and_a_map_given_beside_it_is_used_instead():
    d = CASE.parent / "authorship-map-in-pdf"
    raw = (d / "certificate.pdf").read_bytes()
    v = certificate.verify(raw)
    c = by_id(v)
    assert c["certificate.file"].data == {"from_pdf": "application.txt"} and "printed pages were not compared" in v.statement
    assert c["certificate.authorship_file"].status is c["certificate.authorship_text"].status is Status.PASS
    assert by_id(certificate.verify(raw, TEXT))["certificate.file"].data == {}
    assert by_id(certificate.verify(raw, TEXT + b"x"))["certificate.file"].status is Status.FAIL
    altered = (CASE.parent / "authorship-map-altered" / "authorship.json").read_bytes()
    assert by_id(certificate.verify(raw, TEXT, authorship_file=altered))["certificate.authorship_file"].status is Status.FAIL


def test_a_text_in_the_pdf_that_is_not_the_document_is_never_taken_for_it():
    cert, amap = (CASE / "certificate.json").read_bytes(), (CASE / "authorship.json").read_bytes()
    raw = pdf_fixtures.classic(cert, [("certificate.json", cert), ("authorship.json", amap), ("application.txt", TEXT + b"x")])
    v = certificate.verify(raw)
    c = by_id(v)
    assert c["certificate.file"].status is c["certificate.authorship_text"].status is Status.NOT_CHECKED
    assert any("is not the document" in r for r in c["certificate.file"].reasons) and "No exported file was presented" in v.statement


def test_the_request_takes_the_map_as_a_file():
    from base64 import b64encode

    req = {"kind": "certificate", "certificate_file": b64encode((CASE / "certificate.json").read_bytes()).decode(),
           "file": b64encode(TEXT).decode(), "authorship_file": b64encode((CASE / "authorship.json").read_bytes()).decode()}
    checks = {c["id"]: c["status"] for c in api_verify(req)["checks"]}
    assert checks["certificate.authorship_file"] == checks["certificate.authorship_text"] == "pass"
