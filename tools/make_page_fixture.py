"""The certificate the page's browser cases use for changes made after signing (docs/HOSTED_PAGE.md, section 12.2).

    python tools/make_page_fixture.py      writes tools/pyodide/page/changed/certificate.json and events.json

A document signed, then changed under each version of the event contract and for each kind of reason, and signed again.
The certificate is about the second signature and has no hourly root yet. Test keys only.
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tools")]

import chain_fixtures  # noqa: E402
import make_fixtures  # noqa: E402


def chain() -> chain_fixtures.Writer:
    w = chain_fixtures.Writer("fm-verify page, changed after signing")
    w.contract = "ledger-event/v0.1"
    w.open("s1", ("st-1", "approach", "call:example/approach"))
    w.insert("s1", "st-1", 0, "The proposed request is 120,000 euro.")
    w.bind("s1", "st-1", 0, 20, "budget")
    w.sign("s1", chain_fixtures.EXPORTED, meaning="authorship")
    w.close("s1")
    w.open("s2")
    w.insert("s2", "st-1", 37, " It covers one year.")
    w.unbind("s2", "budget")
    w.close("s2")
    w.contract = "ledger-event/v0.2"
    w.open("s3")
    w.why = ("not_known", None)
    w.resync("s3", changed=(("st-1", 0, 3, "Our"),))
    w.why = ("not_stated", None)
    w.replace("s3", "st-1", 24, 31, "125,000")
    w.why = ("other", "The partner's overhead was missing.")
    w.tool_edit("s3", "st-1", 0, 3, "The")
    w.why = ("funder_request", None)
    w.insert("s3", "st-1", 0, "Budget. ")
    w.why = None
    w.sign("s3", chain_fixtures.EXPORTED, meaning="authorship")
    return w


def main() -> int:
    out = ROOT / "tools" / "pyodide" / "page" / "changed"
    with tempfile.TemporaryDirectory() as t:
        fix = Path(t) / "fixtures"
        shutil.copytree(ROOT / "fixtures", fix)
        make_fixtures.FIX, make_fixtures.REG, w = fix, fix / "bitcoin" / "regtest", chain()
        make_fixtures.build_certificates(w, prefix="page-", headers_name="page-headers.bin", fresh=False, core_only=True)
        # The one case whose certificate has no hourly root: nothing in it asks an explorer.
        cert = (fix / "certificate" / "page-signed-again-later" / "certificate.json").read_bytes()
    out.mkdir(exist_ok=True)
    (out / "certificate.json").write_bytes(cert)
    (out / "events.json").write_text(json.dumps({"contract": "ledger-event/v0.2", "events": w.events}, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
