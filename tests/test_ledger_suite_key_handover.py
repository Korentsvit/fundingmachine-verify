"""A replaced signing key: the Provenance Ledger's fixtures for ledger-certificate/v0.3 and record-certificate/v0.2 (its
fixtures/certificate/v0.3 and fixtures/record-certificate/v0.2, read from a checkout of its repository, not copied here).
Each names what is wrong in ``fails``; this verifier says it in one check, the hour's root record.
"""

import json
import os
from pathlib import Path

import pytest

from fmverify import certificate, pki, record_certificate
from fmverify.bitcoin import REGTEST, HeaderSet
from fmverify.verdict import Outcome, Status

LEDGER = Path(os.environ["FM_LEDGER_REPO"]) if os.environ.get("FM_LEDGER_REPO") else Path("/nonexistent")
V03 = LEDGER / "fixtures/certificate/v0.3"
REC = LEDGER / "fixtures/record-certificate/v0.2"
pytestmark = pytest.mark.skipif(not (V03 / "invalid/expect.json").is_file() or not (REC / "invalid/expect.json").is_file(),
                                reason="set FM_LEDGER_REPO to a checkout of fundingmachine-ledger holding its key handover fixtures")


def _failing(v) -> set:
    return {c.id for c in v.checks if c.status is Status.FAIL}


def _keys(v, check: str) -> list:
    return next(c for c in v.checks if c.id == check).data["keys"]


def _record(cert: Path, sig: Path):
    roots = pki.load_certificates((REC / "one-handover/test-tsa-one.pem").read_bytes() + (REC / "one-handover/test-tsa-two.pem").read_bytes())
    headers = HeaderSet.parse((REC / "one-handover/headers.txt").read_text(encoding="utf-8"), REGTEST, name="headers.txt")
    return record_certificate.verify(cert.read_bytes(), sig.read_bytes(), header_sources=[headers], network=REGTEST, roots=roots)


@pytest.mark.parametrize("name, handovers", [("one-handover", 1), ("two-handovers", 2)])
def test_the_ledgers_valid_handovers(name, handovers):
    chain = json.loads((LEDGER / "fixtures/ledger-event/v0/valid/basic.chain.json").read_text(encoding="utf-8"))
    v = certificate.verify((V03 / f"{name}.certificate.json").read_bytes(), events=chain["events"] if isinstance(chain, dict) else chain)
    assert v.outcome is Outcome.VALID, v.to_text()
    assert len(_keys(v, "certificate.key_handover")) == handovers and "handed over to the issuer's" in v.statement
    v = _record(REC / name / "certificate.json", REC / name / "certificate.sig")
    assert v.outcome is Outcome.VALID, v.to_text()
    assert len(_keys(v, "record_certificate.key_handover")) == handovers
    # The pseudonym is the tenant's first key's, which the handover names.
    assert next(c for c in v.checks if c.id == "record_certificate.pseudonym").status is Status.PASS


def test_the_ledgers_invalid_handovers():
    cases = json.loads((V03 / "invalid/expect.json").read_text(encoding="utf-8"))["cases"]
    assert len(cases) >= 13
    for c in cases:
        v = certificate.verify((V03 / "invalid" / c["file"]).read_bytes())
        assert v.outcome is Outcome.INVALID and _failing(v) == {"certificate.root_record"}, (c["name"], _failing(v))


def test_the_ledgers_invalid_handovers_of_a_record():
    cases = json.loads((REC / "invalid/expect.json").read_text(encoding="utf-8"))["cases"]
    assert len(cases) >= 13
    for c in cases:
        v = _record(REC / "invalid" / c["file"], REC / "invalid" / c["signature"])
        assert v.outcome is Outcome.INVALID, c["name"]
        assert _failing(v) in ({"record_certificate.root_record"}, {"record_certificate.schema"}), (c["name"], _failing(v))
