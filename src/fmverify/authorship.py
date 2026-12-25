"""The full authorship map (authorship-map/v0) beside a certificate, and where its parts sit in the certified text.

A certificate carries the map's figures and ``map_sha256``, the SHA-256 of the full map in RFC 8785 form, and not the
map itself (the Ledger's docs/AUTHORSHIP_MAP.md, In the certificate). A holder can hand the map over as a file.
``check_file`` compares it with the certificate: once its hash is the certified one, its every run is what the issuer
signed. Its own arithmetic is checked too, so an issuer's map that contradicts itself is found.

The map holds lengths and no text. ``check_text`` lays them over the certified document by the Ledger's rule for
text/plain exports (docs/AUTHORSHIP_MAP.md, Text/plain exports, as the Ledger session wrote it on 25 December 2026). It
holds only for the clients in ``CLIENTS``: the text of the map's statements, in the map's order, with one line feed
between two statements and none after the last, in UTF-8 without a byte order mark. It is read by the lengths, never
by splitting at line feeds, since a statement may hold one. A file that does not fit is not marked, and the check says
so; it is never a reason against the certificate. When it fits, the parts fit: that the characters are the ones the
events recorded can be checked only with the document key (``doc_hash``), and the check says that too. The parts it
gives are positions in code points: the verdict never repeats the text.
"""

from __future__ import annotations

from typing import Any

from . import jcs
from .hashes import sha256
from .verdict import Check, Status

CONTRACT = "authorship-map/v0"
RULE = "the statements in the map's order, with one line feed between two statements"
CLIENTS = ("capture-gdocs", "capture-word", "capture-writer")


def _count(value: Any, where: str, least: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < least:
        raise ValueError(f"{where} is not a whole number of {least} or more")
    return value


def _problems(amap: dict, certified: dict) -> list[str]:
    from .ledger_events import FIDELITIES, ORIGINS, _block

    runs, sections, order = [], {}, []
    for i, s in enumerate(amap["statements"]):
        mine = []
        for r in s["runs"]:
            if r["origin"] not in ORIGINS or r["fidelity"] not in FIDELITIES:
                raise ValueError(f"statement {i + 1} names an origin or a fidelity the contract does not")
            mine.append((r["origin"], r["fidelity"], _count(r["seq"], "a run's seq", 1), _count(r["length"], "a run's length", 1)))
        if sum(r[3] for r in mine) != _count(s["length"], "a statement's length"):
            raise ValueError(f"the runs of statement {i + 1} do not add up to its length")
        if s["section_id"] not in sections:
            order.append(s["section_id"])
            sections[s["section_id"]] = []
        sections[s["section_id"]].append(mine)
        runs += mine
    out = []
    if amap["document"] != _block(runs, ORIGINS, 0):
        out.append("the document's figures do not follow from the runs")
    if amap["fidelity"] != _block(runs, FIDELITIES, 1):
        out.append("the fidelity figures do not follow from the runs")
    want = [{"section_id": k, "statements": len(sections[k]), **_block([r for s in sections[k] for r in s], ORIGINS, 0)} for k in order]
    if [{k: v for k, v in s.items() if k != "section_ref"} for s in amap["sections"]] != want:
        out.append("the sections' figures do not follow from the runs")
    out += [f"the certificate's {k} figures are not the map's" for k in ("document", "sections", "fidelity", "activity")
            if amap[k] != certified.get(k)]
    return out


def check_file(raw: bytes, subj: dict) -> tuple[Check, dict | None]:
    """The map file against the certificate's subject, and the map when it holds."""
    def fail(summary: str, *reasons: str) -> tuple[Check, None]:
        return Check("certificate.authorship_file", Status.FAIL, summary, reasons=list(reasons)), None

    certified = subj.get("authorship") if isinstance(subj.get("authorship"), dict) else {}
    try:
        amap = jcs.loads(raw)
        if not isinstance(amap, dict):
            raise ValueError("not a JSON object")
        digest = sha256(jcs.dumps(amap)).hex()
    except (ValueError, RecursionError) as exc:
        return fail("the authorship map could not be read", str(exc))
    if digest != certified.get("map_sha256"):
        return fail("the authorship map given is not the one the certificate covers", f"map: SHA-256 {digest} in RFC 8785 form",
                    f"certificate: map_sha256 {certified.get('map_sha256')}")
    if amap.get("contract") != CONTRACT:
        return Check("certificate.authorship_file", Status.NOT_CHECKED, f"the map's contract, {amap.get('contract')!r}, is not one this verifier knows",
                     reasons=[f"this version reads {CONTRACT}"]), None
    try:
        problems = _problems(amap, certified)
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        problems = [f"the map does not follow its contract: {exc}"]
    if problems:
        return fail("the authorship map is the certificate's, and contradicts itself or the certificate", *problems)
    return Check("certificate.authorship_file", Status.PASS,
                 f"the authorship map given is the one the certificate covers: {len(amap['statements'])} statements, and its figures are the certificate's",
                 data={"map_sha256": digest}), amap


def check_text(amap: dict, exported_file: bytes | None, subj: dict) -> Check:
    """Where the map's runs sit in the certified file, given that both hold. Optional: it never fails a certificate."""
    def no(*reasons: str) -> Check:
        return Check("certificate.authorship_text", Status.NOT_CHECKED, "the map was not laid over the document's text", reasons=list(reasons),
                     required=False)

    if exported_file is None:
        return no("no certified document was given")
    media_type = (subj.get("document") or {}).get("media_type")
    if media_type != "text/plain":
        return no(f"the certified file is {media_type}: only a text/plain file can be compared with the map's lengths")
    try:
        clients = {s["client"]["name"] for s in subj["chain"]["sessions"]}
    except (KeyError, TypeError):
        clients = set()
    if not clients or not clients <= set(CLIENTS):
        return no(f"the rule for text exports holds for {', '.join(CLIENTS)}; this record was written with {', '.join(sorted(map(str, clients))) or 'no named client'}")
    try:
        text = exported_file.decode("utf-8")
    except UnicodeDecodeError:
        return no("the certified file is not UTF-8 text")
    parts, at = [], 0
    for i, s in enumerate(amap["statements"]):
        if i:
            if text[at:at + 1] != "\n":
                return no(f"the file and the map do not fit: no line feed where the map's lengths end statement {i}")
            at += 1
        for r in s["runs"]:
            parts.append({"start": at, "end": at + r["length"], "origin": r["origin"], "fidelity": r["fidelity"], "statement": i + 1})
            at += r["length"]
    if at != len(text):
        return no(f"the file and the map do not fit: the map's statements take {at} characters, the file has {len(text)}")
    return Check("certificate.authorship_text", Status.PASS,
                 f"the authorship map's parts fit the certified text exactly: {RULE}",
                 reasons=["the map holds lengths, not text: the parts fit, and only a holder of the document key can show, with doc_hash, that "
                          "these characters are the ones the events recorded"],
                 data={"rule": RULE, "unit": "unicode_code_point", "length": len(text), "parts": parts}, required=False)
