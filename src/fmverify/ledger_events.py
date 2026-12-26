"""Provenance Ledger event chains (ledger-event/v0 to v0.3) and authorship
maps (authorship-map/v0), checked from the chain alone.

Written from the Provenance Ledger session's docs/EVENT_CONTRACT.md,
docs/AUTHORSHIP_MAP.md and its JSON Schemas (read 16 October 2026), not from
its code. The schema's constraints are encoded here by hand, so this module
needs no schema file and no JSON Schema library.

v0.1 is an addition, proposed on 16 October 2026 (the Ledger's branch, not
yet its main): ``capture.resync`` for changes made while capture was off,
``import.paste`` from an ``unknown`` source, and a ``sign`` with ``meaning``
and ``signer_name_hash``; the reserved actor ``person:unattributed`` never
signs. v0.2 is a second addition (read 25 December 2026, the Ledger's main at
4571580c): ``change_reason`` on an event that changes the text or
its evidence, required once the document is signed. v0.3 is a third (read 26
December 2026, the Ledger's pull request 190): a ``sign`` states its meaning
and what the signer executed to sign (signing_authn.py). A chain may mix versions; each event is checked against its own
version, and its signature names that version.

``validate_chain`` applies the contract's chain rules in the contract's
order and stops at the first failure, with the contract's code.
``authorship_map`` builds the map of the state after a given event.

The Ledger may serve an event with a mark such as ``withheld:1`` in place of
an actor's id, and the hash of the event as written in a member ``withheld``
(its docs/EVENT_STORE.md, Withholding). The hash can then not be computed, so
nothing ties what is shown of that event to what was signed. Such a chain is
checked as far as it goes and is neither passed nor called altered.
"""

from __future__ import annotations

import datetime as _dt
import re
from bisect import bisect_left
from itertools import accumulate
from operator import itemgetter
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import jcs, signing_authn
from .base58 import EncodingError, b64url_decode
from .hashes import sha256

CONTRACT = "ledger-event/v0"
CONTRACT_V01 = "ledger-event/v0.1"
CONTRACT_V02 = "ledger-event/v0.2"
CONTRACT_V03 = "ledger-event/v0.3"
CONTRACTS = (CONTRACT, CONTRACT_V01, CONTRACT_V02, CONTRACT_V03)
CHANGE_REASONS = ("correction", "clarification", "reviewer_request", "funder_request", "new_evidence", "formatting", "other", "not_stated")
REASONED = {"edit.insert", "edit.delete", "edit.replace", "edit.move", "import.paste", "tool.generate", "tool.edit", "evidence.bind",
            "evidence.unbind", "capture.resync"}  # the events that change the text or its evidence
WITHHELD_PLACES = ("actor.id", "payload.accepted_by")  # where an event names a person
UNATTRIBUTED = "person:unattributed"
MEANINGS = ("authorship", "review", "approval", "responsibility")
MAX_RESYNC_ENTRIES = 10000
ZERO = "0" * 64
MAXINT = 9007199254740991
TYPES = ["session.open", "session.close", "edit.insert", "edit.delete", "edit.replace", "edit.move", "import.paste",
         "tool.generate", "tool.edit", "evidence.bind", "evidence.unbind", "statement.split", "statement.merge", "sign"]
FIDELITIES = ["live", "snapshot_diff", "tool_report", "reconstructed", "declared"]
ORIGINS = ["human_typed", "imported", "tool_generated", "tool_edited"]
ORIGIN_OF = {"edit.insert": "human_typed", "edit.replace": "human_typed", "import.paste": "imported",
             "tool.generate": "tool_generated", "tool.edit": "tool_edited"}

_RE = {
    "hash": re.compile(r"^[0-9a-f]{64}$"),
    "uuid": re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),
    "local_id": re.compile(r"^[A-Za-z0-9_-]{1,64}$"),
    "actor_id": re.compile(r"^[A-Za-z0-9._:-]{1,128}$"),
    "tenant": re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$"),
    "ts": re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$"),
    "section_ref": re.compile(r"^call:[A-Za-z0-9._-]{1,64}/[A-Za-z0-9._-]{1,64}$"),
    "client_name": re.compile(r"^[A-Za-z0-9._-]{1,64}$"),
    "client_version": re.compile(r"^[A-Za-z0-9.+_-]{1,64}$"),
    "public_key": re.compile(r"^[A-Za-z0-9_-]{43}$"),
    "sig": re.compile(r"^[A-Za-z0-9_-]{86}$"),
    "date": re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"),
    "licence": re.compile(r"^(unknown|LicenseRef-[A-Za-z0-9.-]{1,64}|[A-Za-z0-9.+-]{1,64})$"),
    "ref": re.compile(r"^(vault:(fact|evidence|claim):[A-Za-z0-9_-]{1,64}|atlas:[A-Za-z0-9._-]{1,128}|"
                      r"call:[A-Za-z0-9._-]{1,64}/[A-Za-z0-9._-]{1,64}|kg:(doi|pmid|pmcid|nct):[^\s]{1,256}|url:https://[^\s]{1,2000})$"),
    "credential_id": re.compile(r"^[A-Za-z0-9_-]{8,1400}$"),
    "passkey_key": re.compile(r"^[A-Za-z0-9_-]{122}$"),
    "authenticator_data": re.compile(r"^[A-Za-z0-9_-]{50,1400}$"),
    "client_data": re.compile(r"^[A-Za-z0-9_-]{32,2800}$"),
    "passkey_sig": re.compile(r"^[A-Za-z0-9_-]{80,100}$"),
    "withheld_mark": re.compile(r"^withheld:[1-9][0-9]{0,15}$"),
    "media_type": re.compile(r"^[a-z0-9.+-]+/[a-z0-9.+-]+$"),
}


class SchemaError(ValueError):
    pass


class UnknownContract(SchemaError):
    """An event names a contract version this verifier does not read: the
    chain cannot be checked past it, which is not a contradiction."""


class UnknownWithholding(UnknownContract):
    """Something is withheld in a place this verifier does not know: the
    same, for another reason."""


def _fail(where: str, why: str):
    raise SchemaError(f"{where}: {why}")


def _obj(v: Any, where: str, required: tuple, optional: tuple = ()) -> dict:
    if not isinstance(v, dict):
        _fail(where, "must be an object")
    missing = [k for k in required if k not in v]
    if missing:
        _fail(where, f"missing {', '.join(missing)}")
    extra = sorted(set(v) - set(required) - set(optional))
    if extra:
        _fail(where, f"fields not in the contract: {', '.join(extra)}")
    return v


def _str(v: Any, kind: str, where: str) -> None:
    if not isinstance(v, str) or not _RE[kind].match(v):
        _fail(where, f"is not a valid {kind}")


def _opt(v: Any, kind: str, where: str) -> None:
    if v is not None:
        _str(v, kind, where)


def _int(v: Any, lo: int, where: str) -> None:
    if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= MAXINT:
        _fail(where, f"must be an integer from {lo}")


def _text(v: Any, lo: int, hi: int, where: str) -> None:
    if not isinstance(v, str) or not lo <= len(v) <= hi:
        _fail(where, f"must be a string of {lo} to {hi} characters")


def _payload(t: str, p: Any, seq: int, v01: bool = False, v02: bool = False, v03: bool = False) -> None:
    w = f"payload ({t})"
    if v02 and t in REASONED and isinstance(p, dict) and "change_reason" in p:
        why = _obj(p["change_reason"], f"{w}.change_reason", ("code", "note_hash"))
        if why["code"] not in CHANGE_REASONS + (("not_known",) if t == "capture.resync" else ()):
            _fail(f"{w}.change_reason.code", f"is not a reason the contract names for {t}")
        (_str if why["code"] == "other" else _opt)(why["note_hash"], "hash", f"{w}.change_reason.note_hash")
        p = {k: v for k, v in p.items() if k != "change_reason"}
    if t == "session.open":
        _obj(p, w, ("client", "client_key"), ("genesis",))
        _obj(p["client"], f"{w}.client", ("name", "version"))
        _str(p["client"]["name"], "client_name", f"{w}.client.name")
        _str(p["client"]["version"], "client_version", f"{w}.client.version")
        _obj(p["client_key"], f"{w}.client_key", ("alg", "public_key"))
        if p["client_key"]["alg"] != "ed25519":
            _fail(f"{w}.client_key.alg", "must be ed25519")
        _str(p["client_key"]["public_key"], "public_key", f"{w}.client_key.public_key")
        if "genesis" in p:
            g = _obj(p["genesis"], f"{w}.genesis", ("statement_id", "section_id", "section_ref", "key_commitment"))
            _str(g["statement_id"], "local_id", f"{w}.genesis.statement_id")
            _str(g["section_id"], "local_id", f"{w}.genesis.section_id")
            _opt(g["section_ref"], "section_ref", f"{w}.genesis.section_ref")
            _str(g["key_commitment"], "hash", f"{w}.genesis.key_commitment")
        if seq == 1 and "genesis" not in p:
            _fail(w, "the first event must carry genesis")
    elif t == "session.close":
        _obj(p, w, ("reason",))
        if p["reason"] not in ("user", "idle", "client_exit", "error"):
            _fail(f"{w}.reason", "is not a reason the contract names")
    elif t == "edit.insert":
        _obj(p, w, ("length",))
        _int(p["length"], 1, f"{w}.length")
    elif t == "edit.delete":
        _obj(p, w, ())
    elif t == "edit.replace":
        _obj(p, w, ("length", "removed_hash"))
        _int(p["length"], 1, f"{w}.length")
        _str(p["removed_hash"], "hash", f"{w}.removed_hash")
    elif t == "edit.move":
        _obj(p, w, ("to",))
        _obj(p["to"], f"{w}.to", ("statement_id", "offset"))
        _str(p["to"]["statement_id"], "local_id", f"{w}.to.statement_id")
        _int(p["to"]["offset"], 0, f"{w}.to.offset")
    elif t == "import.paste":
        _obj(p, w, ("length", "removed_hash", "source"))
        _int(p["length"], 1, f"{w}.length")
        _opt(p["removed_hash"], "hash", f"{w}.removed_hash")
        _obj(p["source"], f"{w}.source", ("kind", "ref_hash"))
        kinds = ("clipboard", "file", "web", "other_document", "preexisting") + (("unknown",) if v01 else ())
        if p["source"]["kind"] not in kinds:
            _fail(f"{w}.source.kind", "is not a kind the contract names")
        _opt(p["source"]["ref_hash"], "hash", f"{w}.source.ref_hash")
        if p["source"]["kind"] == "unknown" and p["source"]["ref_hash"] is not None:
            _fail(f"{w}.source.ref_hash", "must be null when the source is unknown")
    elif t in ("tool.generate", "tool.edit"):
        _obj(p, w, ("length", "removed_hash", "prompt_hash", "accepted_by"))
        _int(p["length"], 1 if t == "tool.generate" else 0, f"{w}.length")
        if t == "tool.generate":
            _opt(p["removed_hash"], "hash", f"{w}.removed_hash")
        else:
            _str(p["removed_hash"], "hash", f"{w}.removed_hash")
        _opt(p["prompt_hash"], "hash", f"{w}.prompt_hash")
        _opt(p["accepted_by"], "actor_id", f"{w}.accepted_by")
    elif t == "evidence.bind":
        _obj(p, w, ("binding_id", "source", "date", "licence", "page_hash", "quoted_span"))
        _str(p["binding_id"], "uuid", f"{w}.binding_id")
        src = _obj(p["source"], f"{w}.source", ("ref", "visibility"))
        if not isinstance(src["ref"], str) or len(src["ref"]) > 2048:
            _fail(f"{w}.source.ref", "is not a reference the contract allows")
        _str(src["ref"], "ref", f"{w}.source.ref")
        if src["visibility"] not in ("public", "tenant_private"):
            _fail(f"{w}.source.visibility", "must be public or tenant_private")
        date = _obj(p["date"], f"{w}.date", ("kind", "value"))
        if date["kind"] not in ("retrieved", "edition"):
            _fail(f"{w}.date.kind", "must be retrieved or edition")
        _str(date["value"], "date", f"{w}.date.value")
        _str(p["licence"], "licence", f"{w}.licence")
        _str(p["page_hash"], "hash", f"{w}.page_hash")
        qs = _obj(p["quoted_span"], f"{w}.quoted_span", ("quote_hash", "locator"))
        _str(qs["quote_hash"], "hash", f"{w}.quoted_span.quote_hash")
        if qs["locator"] is not None:
            _text(qs["locator"], 1, 256, f"{w}.quoted_span.locator")
        if src["visibility"] == "tenant_private" and qs["locator"] is not None:
            _fail(f"{w}.quoted_span.locator", "must be null for a tenant_private source")
    elif t == "evidence.unbind":
        _obj(p, w, ("binding_id", "reason"))
        _str(p["binding_id"], "uuid", f"{w}.binding_id")
        if p["reason"] not in ("wrong_source", "superseded", "withdrawn", "other"):
            _fail(f"{w}.reason", "is not a reason the contract names")
    elif t == "statement.split":
        _obj(p, w, ("new_statement_id", "section_id", "section_ref"))
        _str(p["new_statement_id"], "local_id", f"{w}.new_statement_id")
        _opt(p["section_id"], "local_id", f"{w}.section_id")
        _opt(p["section_ref"], "section_ref", f"{w}.section_ref")
    elif t == "statement.merge":
        _obj(p, w, ("merged_statement_id",))
        _str(p["merged_statement_id"], "local_id", f"{w}.merged_statement_id")
    elif t == "capture.resync":
        _obj(p, w, ("removed", "changed", "added"))
        for part in ("removed", "changed", "added"):
            if not isinstance(p[part], list) or len(p[part]) > MAX_RESYNC_ENTRIES:
                _fail(f"{w}.{part}", f"is not a list of at most {MAX_RESYNC_ENTRIES} entries")
        if not (p["removed"] or p["changed"] or p["added"]):
            _fail(w, "a capture.resync records at least one change")
        for j, x in enumerate(p["removed"]):
            _obj(x, f"{w}.removed[{j}]", ("statement_id", "removed_hash"))
            _str(x["statement_id"], "local_id", f"{w}.removed[{j}].statement_id")
            _str(x["removed_hash"], "hash", f"{w}.removed[{j}].removed_hash")
        for j, x in enumerate(p["changed"]):
            _obj(x, f"{w}.changed[{j}]", ("statement_id", "start", "end", "removed_hash", "length", "content_hash"))
            _str(x["statement_id"], "local_id", f"{w}.changed[{j}].statement_id")
            for k in ("start", "end", "length"):
                _int(x[k], 0, f"{w}.changed[{j}].{k}")
            _opt(x["removed_hash"], "hash", f"{w}.changed[{j}].removed_hash")
            _opt(x["content_hash"], "hash", f"{w}.changed[{j}].content_hash")
        for j, x in enumerate(p["added"]):
            _obj(x, f"{w}.added[{j}]", ("statement_id", "after", "section_id", "section_ref", "length", "content_hash"))
            _str(x["statement_id"], "local_id", f"{w}.added[{j}].statement_id")
            _opt(x["after"], "local_id", f"{w}.added[{j}].after")
            _str(x["section_id"], "local_id", f"{w}.added[{j}].section_id")
            _opt(x["section_ref"], "section_ref", f"{w}.added[{j}].section_ref")
            _int(x["length"], 0, f"{w}.added[{j}].length")
            _opt(x["content_hash"], "hash", f"{w}.added[{j}].content_hash")
    elif t == "sign":
        if v03:
            _obj(p, w, ("exported", "declaration_hash", "meaning", "authn"), ("signer_name_hash",))
            if p["authn"] is not None:  # null: nothing was recorded
                _authn(p["authn"], f"{w}.authn")
        else:
            _obj(p, w, ("exported", "declaration_hash"), ("meaning", "signer_name_hash") if v01 else ())
        if "meaning" in p and p["meaning"] not in MEANINGS:
            _fail(f"{w}.meaning", "is not a meaning the contract names")
        if "signer_name_hash" in p:
            _str(p["signer_name_hash"], "hash", f"{w}.signer_name_hash")
        ex = _obj(p["exported"], f"{w}.exported", ("sha256", "media_type", "byte_length"))
        _str(ex["sha256"], "hash", f"{w}.exported.sha256")
        if not isinstance(ex["media_type"], str) or len(ex["media_type"]) > 128:
            _fail(f"{w}.exported.media_type", "is not a media type")
        _str(ex["media_type"], "media_type", f"{w}.exported.media_type")
        _int(ex["byte_length"], 0, f"{w}.exported.byte_length")
        _opt(p["declaration_hash"], "hash", f"{w}.declaration_hash")


def _authn(a: Any, w: str) -> None:
    _obj(a, w, ("components", "provider_event_hash", "evidence"))
    c = a["components"]
    if not isinstance(c, list) or not c or not all(isinstance(x, str) and x in signing_authn.COMPONENTS for x in c) or len(set(c)) != len(c):
        _fail(f"{w}.components", "is not a list of different components the contract names")
    _opt(a["provider_event_hash"], "hash", f"{w}.provider_event_hash")
    if a["evidence"] is not None:
        x = _obj(a["evidence"], f"{w}.evidence", signing_authn.EVIDENCE)
        if x["kind"] != "webauthn":
            _fail(f"{w}.evidence.kind", "must be webauthn")
        for k, kind in (("credential_id", "credential_id"), ("public_key", "passkey_key"), ("authenticator_data", "authenticator_data"),
                        ("client_data", "client_data"), ("signature", "passkey_sig")):
            _str(x[k], kind, f"{w}.evidence.{k}")


# Per type: actor kind required (None for either), range (True required, False null), content_hash (True, False, None for either).
_SHAPE = {
    "session.open": (None, False, False), "session.close": (None, False, False),
    "edit.insert": ("human", True, True), "edit.delete": ("human", True, True), "edit.replace": ("human", True, True),
    "edit.move": ("human", True, True), "import.paste": ("human", True, True),
    "tool.generate": ("tool", True, True), "tool.edit": ("tool", True, None),
    "evidence.bind": ("human", True, True), "evidence.unbind": ("human", False, False),
    "statement.split": (None, True, False), "statement.merge": (None, True, False), "sign": ("human", False, False),
    "capture.resync": ("human", False, False),
}
FIELDS = ("contract", "event_id", "type", "doc_id", "tenant_id", "session_id", "seq", "ts", "actor", "range",
          "content_hash", "doc_hash", "prev_hash", "capture_fidelity", "payload", "client_sig")


def check_schema(ev: Any) -> None:
    """Raise SchemaError where the event breaks the contract's schema."""
    _obj(ev, "event", FIELDS)
    if ev["contract"] not in CONTRACTS:
        raise UnknownContract("contract", f"{ev['contract']!r} is not a contract version this verifier reads ({', '.join(CONTRACTS)})")
    v03 = ev["contract"] == CONTRACT_V03
    v02 = v03 or ev["contract"] == CONTRACT_V02
    v01 = v02 or ev["contract"] == CONTRACT_V01
    for k in ("event_id", "doc_id", "session_id"):
        _str(ev[k], "uuid", k)
    if ev["type"] not in TYPES + (["capture.resync"] if v01 else []):
        _fail("type", f"is not an event type {ev['contract']} names")
    _str(ev["tenant_id"], "tenant", "tenant_id")
    _int(ev["seq"], 1, "seq")
    _str(ev["ts"], "ts", "ts")
    try:
        _dt.datetime.strptime(ev["ts"], "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        _fail("ts", "is not a real date and time")
    actor = _obj(ev["actor"], "actor", ("kind", "id"), ("tool_name", "model_id"))
    if actor["kind"] not in ("human", "tool"):
        _fail("actor.kind", "must be human or tool")
    _str(actor["id"], "actor_id", "actor.id")
    if actor["kind"] == "human" and ("tool_name" in actor or "model_id" in actor):
        _fail("actor", "a person carries no tool_name or model_id")
    if actor["kind"] == "tool":
        if "tool_name" not in actor or "model_id" not in actor:
            _fail("actor", "a tool must carry tool_name and model_id")
        _text(actor["tool_name"], 1, 128, "actor.tool_name")
        if actor["model_id"] is not None:
            _text(actor["model_id"], 1, 128, "actor.model_id")
    if ev["range"] is not None:
        r = _obj(ev["range"], "range", ("statement_id", "start", "end"))
        _str(r["statement_id"], "local_id", "range.statement_id")
        _int(r["start"], 0, "range.start")
        _int(r["end"], 0, "range.end")
    _opt(ev["content_hash"], "hash", "content_hash")
    _str(ev["doc_hash"], "hash", "doc_hash")
    _str(ev["prev_hash"], "hash", "prev_hash")
    if ev["capture_fidelity"] not in FIDELITIES:
        _fail("capture_fidelity", "is not a fidelity the contract names")
    sig = _obj(ev["client_sig"], "client_sig", ("alg", "key_id", "sig"))
    if sig["alg"] != "ed25519":
        _fail("client_sig.alg", "must be ed25519")
    _str(sig["key_id"], "hash", "client_sig.key_id")
    _str(sig["sig"], "sig", "client_sig.sig")
    if ev["seq"] == 1:
        if ev["type"] != "session.open":
            _fail("type", "the first event must be session.open")
        if ev["prev_hash"] != ZERO:
            _fail("prev_hash", "the first event's prev_hash must be 64 zeros")
    kind, needs_range, needs_content = _SHAPE[ev["type"]]
    if kind is not None and actor["kind"] != kind:
        _fail("actor.kind", f"{ev['type']} must be made by a {kind}")
    if needs_range and ev["range"] is None:
        _fail("range", f"{ev['type']} needs a range")
    if not needs_range and ev["range"] is not None:
        _fail("range", f"{ev['type']} carries no range")
    if needs_content is True and ev["content_hash"] is None:
        _fail("content_hash", f"{ev['type']} needs a content hash")
    if needs_content is False and ev["content_hash"] is not None:
        _fail("content_hash", f"{ev['type']} carries no content hash")
    if ev["type"] == "capture.resync" and ev["capture_fidelity"] != "reconstructed":
        _fail("capture_fidelity", "a capture.resync is reconstructed")
    if v01 and ev["type"] == "sign" and actor["id"] == UNATTRIBUTED:
        _fail("actor.id", f"{UNATTRIBUTED} stands for no one and never signs")
    _payload(ev["type"], ev["payload"], ev["seq"], v01, v02, v03)


def event_hash(ev: dict) -> str:
    return sha256(jcs.dumps({k: v for k, v in ev.items() if k != "client_sig"})).hex()


Run = tuple  # (origin, fidelity, seq, length): code points of one origin and fidelity, from one event


_LEN = itemgetter(3)


def _cut(runs: list, at: int) -> tuple[list, list]:
    """The runs before and from code point ``at`` (C-level search and slicing:
    a chain of many small edits makes many runs)."""
    if at <= 0:
        return [], list(runs)
    ends = list(accumulate(map(_LEN, runs)))
    i = bisect_left(ends, at)
    if i == len(runs):
        return list(runs), []
    if ends[i] == at:
        return runs[: i + 1], runs[i + 1:]
    r = runs[i]
    k = at - (ends[i] - r[3])
    return runs[:i] + [r[:3] + (k,)], [r[:3] + (r[3] - k,)] + runs[i + 1:]


def _join(a: list, b: list) -> list:
    """Two normalised run lists, joined; only the seam can merge."""
    if a and b and a[-1][:3] == b[0][:3]:
        return a[:-1] + [a[-1][:3] + (a[-1][3] + b[0][3],)] + b[1:]
    return a + b


def _norm(runs: list) -> list:
    """Adjacent runs of the same origin, fidelity and event, merged; empty runs dropped."""
    out: list = []
    for r in runs:
        if r[3] == 0:
            continue
        if out and out[-1][:3] == r[:3]:
            out[-1] = r[:3] + (out[-1][3] + r[3],)
        else:
            out.append(r)
    return out


@dataclass(eq=False)
class Statement:
    """A statement's text as runs, never one entry per code point: an event
    may state a length up to 2^53 - 1, and memory must follow the number of
    events, not the lengths they claim."""
    statement_id: str
    section_id: str
    runs: list = field(default_factory=list)
    length: int = field(init=False)  # kept with the runs, never recounted per event

    def __post_init__(self) -> None:
        self.length = sum(map(_LEN, self.runs))

    def set_runs(self, runs: list, length: int | None = None) -> None:
        self.runs = runs
        self.length = sum(map(_LEN, runs)) if length is None else length

    def replace(self, start: int, end: int, insert: list) -> list:
        """Replace code points [start, end) with ``insert`` (normalised runs);
        return the removed runs."""
        before, rest = _cut(self.runs, start)
        removed, after = _cut(rest, end - start)
        self.set_runs(_join(_join(before, insert), after), self.length - (end - start) + sum(map(_LEN, insert)))
        return removed


@dataclass
class State:
    tenant_id: str = ""
    doc_id: str = ""
    statements: list[Statement] = field(default_factory=list)
    used_ids: set = field(default_factory=set)
    sections: dict = field(default_factory=dict)  # section_id -> section_ref, first given
    sessions: dict = field(default_factory=dict)  # session_id -> {public_key, key_id, client, opened_seq, closed_seq}
    bindings: dict = field(default_factory=dict)  # binding_id -> statement_id, active
    used_bindings: set = field(default_factory=set)
    inserted: dict = field(default_factory=lambda: dict.fromkeys(ORIGINS, 0))
    deleted: int = 0
    hashes: list[str] = field(default_factory=list)
    event_ids: set = field(default_factory=set)
    signed: int | None = None  # seq of the last sign event
    last: tuple | None = None  # (type, session_id) of the last event applied
    authenticated: set = field(default_factory=set)  # (session_id, actor id) of each v0.3 signature
    withheld: list = field(default_factory=list)  # seq of each event served with something withheld
    unchecked_passkeys: list = field(default_factory=list)  # seq of each of those that a passkey signed

    by_id: dict = field(default_factory=dict)  # statement_id -> Statement, for the statements in the document

    def find(self, sid: str) -> int | None:
        s = self.by_id.get(sid)
        return None if s is None else self.statements.index(s)  # identity comparison, in C

    def add(self, at: int, s: "Statement") -> None:
        self.statements.insert(at, s)
        self.by_id[s.statement_id] = s

    def drop(self, at: int) -> None:
        del self.by_id[self.statements[at].statement_id]
        del self.statements[at]


class ChainError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class ChainResult:
    ok: bool
    count: int
    state: State
    index: int | None = None
    seq: int | None = None
    code: str | None = None
    message: str | None = None
    unknown_contract: bool = False  # it names something this verifier does not read: a version, or a place where something is withheld
    unknown_place: bool = False  # of those, the second

    @property
    def unknown(self) -> str:
        return ("has something withheld in a place this verifier does not know" if self.unknown_place else
                "names a contract version this verifier does not read")

    @property
    def unread(self) -> str | None:
        """Why the chain could not be checked in full, where that is no
        contradiction: every caller asks this before it calls a chain broken."""
        if self.code == "withheld":
            return self.message
        return f"the event at seq {self.seq} {self.unknown}" if self.unknown_contract else None

    @property
    def head(self) -> str | None:
        return self.state.hashes[-1] if self.state.hashes else None


def _verify_sig(public_b64: str, ev: dict, ehash: str) -> bool:
    try:
        public = b64url_decode(public_b64)
        sig = b64url_decode(ev["client_sig"]["sig"])
        Ed25519PublicKey.from_public_bytes(public).verify(sig, f"{ev['contract']}:{ehash}".encode("utf-8"))
        return True
    except (InvalidSignature, ValueError, EncodingError):
        return False


def _apply(st: State, ev: dict, i: int, prev: dict | None, withheld: str | None = None) -> None:
    t, r, p, seq = ev["type"], ev["range"], ev["payload"], ev["seq"]
    if prev is None:
        st.tenant_id, st.doc_id = ev["tenant_id"], ev["doc_id"]
    else:
        if seq != prev["seq"] + 1:
            raise ChainError("seq_gap", f"seq {seq} follows {prev['seq']}")
    if prev is None and seq != 1:
        raise ChainError("seq_gap", f"the chain starts at seq {seq}")
    ehash = withheld or event_hash(ev)
    want_prev = st.hashes[-1] if st.hashes else ZERO
    if ev["prev_hash"] != want_prev:
        raise ChainError("prev_hash_mismatch", "prev_hash is not the previous event's hash")
    if prev is not None and ev["ts"] < prev["ts"]:
        raise ChainError("ts_backwards", f"{ev['ts']} is earlier than {prev['ts']}")
    if ev["doc_id"] != st.doc_id:
        raise ChainError("doc_mismatch", "the event names another document")
    if ev["tenant_id"] != st.tenant_id:
        raise ChainError("tenant_mismatch", "the event names another tenant")
    if ev["event_id"] in st.event_ids:
        raise ChainError("event_id_duplicate", f"event_id {ev['event_id']} repeats")
    sid = ev["session_id"]
    session = st.sessions.get(sid)
    if t == "session.open":
        public = p["client_key"]["public_key"]
        key_id = sha256(b64url_decode(public)).hex()
    else:
        public, key_id = (session["public_key"], session["key_id"]) if session else (None, None)
    if key_id is not None and ev["client_sig"]["key_id"] != key_id:
        raise ChainError("key_mismatch", "the event is not signed with its session's key")
    if public is not None and not _verify_sig(public, ev, ehash):
        raise ChainError("bad_signature", "client_sig does not verify")
    if t == "session.open":
        if sid in st.sessions:
            raise ChainError("session_reopened", "the session was opened before")
    elif session is None:
        raise ChainError("session_unknown", "the session was never opened")
    elif session["closed_seq"] is not None:
        raise ChainError("session_closed", "the session is closed")
    if t == "session.open" and "genesis" in p and seq != 1:
        raise ChainError("genesis_not_first", "only seq 1 carries genesis")
    if ev["contract"] in (CONTRACT_V02, CONTRACT_V03) and st.signed is not None and t in REASONED and "change_reason" not in p:
        raise ChainError("change_reason_missing", f"the document was signed at seq {st.signed}, and a change after it carries change_reason")
    if t == "capture.resync" and st.last != ("session.open", sid):
        raise ChainError("resync_not_first", "a capture.resync must directly follow its session's session.open")

    if t == "sign" and p.get("authn") is not None:
        why = signing_authn.problem(ev, (sid, ev["actor"]["id"]) in st.authenticated, withheld is None)
        if why:
            raise ChainError(*why)

    # Statements and ranges.
    target = None
    if r is not None:
        target = st.find(r["statement_id"])
        if target is None:
            raise ChainError("statement_unknown", f"statement {r['statement_id']} does not exist")
    if t == "edit.move" and st.find(p["to"]["statement_id"]) is None:
        raise ChainError("statement_unknown", f"statement {p['to']['statement_id']} does not exist")
    if t == "statement.merge" and st.find(p["merged_statement_id"]) is None:
        raise ChainError("statement_unknown", f"statement {p['merged_statement_id']} does not exist")
    if t == "statement.split" and p["new_statement_id"] in st.used_ids:
        raise ChainError("statement_id_reused", f"statement id {p['new_statement_id']} was used before")
    if r is not None:
        start, end, length = r["start"], r["end"], st.statements[target].length
        empty = start == end
        if t in ("edit.insert", "statement.split", "statement.merge") and not empty:
            raise ChainError("range_not_empty", f"{t} needs an empty range")
        # [start, end) is half-open: with end at or before start it holds nothing, so a type needing a
        # non-empty range fails as range_empty, as the Ledger's own validator reads its contract.
        if t in ("edit.delete", "edit.replace", "edit.move", "tool.edit") and end <= start:
            raise ChainError("range_empty", f"{t} needs a non-empty range")
        if start > end or end > length:
            raise ChainError("range_out_of_bounds", f"[{start}, {end}) is outside a statement of {length}")
        if t == "edit.move":
            dest = st.find(p["to"]["statement_id"])
            room = st.statements[dest].length - ((end - start) if dest == target else 0)
            if p["to"]["offset"] > room:
                raise ChainError("range_out_of_bounds", f"move offset {p['to']['offset']} is outside a statement of {room}")
        if t in ("import.paste", "tool.generate") and (p["removed_hash"] is None) != empty:
            raise ChainError("removed_hash_mismatch", "removed_hash must be null exactly when the range is empty")
        if t == "tool.edit" and (ev["content_hash"] is None) != (p["length"] == 0):
            raise ChainError("content_hash_mismatch", "content_hash must be null exactly when the tool only removes")
        if t == "statement.merge":
            merged = st.find(p["merged_statement_id"])
            if merged != target + 1:
                raise ChainError("merge_not_adjacent", "the merged statement is not directly after the surviving one")
            if start != length:
                raise ChainError("range_mismatch", "a merge's range must be at the end of the surviving statement")
    if t == "statement.split":
        _check_section(st, p["section_id"], p["section_ref"])
    if t == "evidence.bind":
        if p["binding_id"] in st.used_bindings:
            raise ChainError("binding_duplicate", f"binding {p['binding_id']} is not new")
    if t == "evidence.unbind" and p["binding_id"] not in st.bindings:
        raise ChainError("binding_unknown", f"binding {p['binding_id']} is not active")

    # Apply.
    st.event_ids.add(ev["event_id"])
    st.last = (t, sid)
    fid = ev["capture_fidelity"]
    if t == "session.open":
        st.sessions[sid] = {"public_key": public, "key_id": key_id, "client": p["client"], "opened_seq": seq, "closed_seq": None}
        if "genesis" in p:
            g = p["genesis"]
            st.add(len(st.statements), Statement(g["statement_id"], g["section_id"]))
            st.used_ids.add(g["statement_id"])
            st.sections.setdefault(g["section_id"], g["section_ref"])
    elif t == "session.close":
        session["closed_seq"] = seq
    elif t in ("edit.insert", "edit.delete", "edit.replace", "import.paste", "tool.generate", "tool.edit"):
        n = 0 if t == "edit.delete" else p["length"]
        st.statements[target].replace(start, end, [(ORIGIN_OF[t], fid, seq, n)] if n else [])
        st.deleted += end - start
        if n:
            st.inserted[ORIGIN_OF[t]] += n
    elif t == "edit.move":
        seg = st.statements[target].replace(start, end, [])
        dest = st.statements[st.find(p["to"]["statement_id"])]
        dest.replace(p["to"]["offset"], p["to"]["offset"], seg)
    elif t == "evidence.bind":
        st.bindings[p["binding_id"]] = r["statement_id"]
        st.used_bindings.add(p["binding_id"])
    elif t == "evidence.unbind":
        del st.bindings[p["binding_id"]]
    elif t == "statement.split":
        s = st.statements[target]
        section = p["section_id"] if p["section_id"] is not None else s.section_id
        if p["section_id"] is not None:
            st.sections.setdefault(section, p["section_ref"])
        before, after = _cut(s.runs, start)
        new = Statement(p["new_statement_id"], section, after)
        s.set_runs(before, start)
        st.add(target + 1, new)
        st.used_ids.add(p["new_statement_id"])
    elif t == "statement.merge":
        s, m = st.statements[target], st.statements[target + 1]
        s.set_runs(_join(s.runs, m.runs), s.length + m.length)
        st.drop(target + 1)
        for b, owner in st.bindings.items():
            if owner == m.statement_id:
                st.bindings[b] = s.statement_id
    elif t == "capture.resync":
        _resync(st, p, seq, fid)
    elif t == "sign":
        st.signed = seq
        if p.get("authn") is not None:
            st.authenticated.add((sid, ev["actor"]["id"]))
    st.hashes.append(ehash)


def _check_section(st: State, section_id: str | None, section_ref: str | None) -> None:
    """``section_ref_conflict``: "A section keeps the section_ref it was first
    given." A null ref on a known section claims nothing; a ref without a
    section id names no section."""
    if section_id is None:
        if section_ref is not None:
            raise ChainError("section_ref_conflict", "a section_ref is given without a section_id")
        return
    if section_id in st.sections and section_ref is not None and st.sections[section_id] != section_ref:
        raise ChainError("section_ref_conflict", f"section {section_id} already has section_ref {st.sections[section_id]}")


def _resync(st: State, p: dict, seq: int, fid: str) -> None:
    """docs/EVENT_CONTRACT.md, v0.1: the entries are checked and applied one
    by one, removed, then changed, then added, each in array order, so an
    offset or an ``after`` is read in the document as the entries before it
    left it; each entry against the chain rules in their order."""
    for x in p["removed"]:
        i = st.find(x["statement_id"])
        if i is None:
            raise ChainError("statement_unknown", f"statement {x['statement_id']} does not exist")
        st.deleted += st.statements[i].length
        st.drop(i)
        for b in [b for b, owner in st.bindings.items() if owner == x["statement_id"]]:
            del st.bindings[b]  # a binding ends with its statement
    for x in p["changed"]:
        i = st.find(x["statement_id"])
        if i is None:
            raise ChainError("statement_unknown", f"statement {x['statement_id']} does not exist")
        stmt, start, end = st.statements[i], x["start"], x["end"]
        if start > end or end > stmt.length:
            raise ChainError("range_out_of_bounds", f"[{start}, {end}) is outside a statement of {stmt.length}")
        if (x["removed_hash"] is None) != (start == end):
            raise ChainError("removed_hash_mismatch", "removed_hash must be null exactly when the span is empty")
        if (x["content_hash"] is None) != (x["length"] == 0):
            raise ChainError("content_hash_mismatch", "content_hash must be null exactly when length is 0")
        stmt.replace(start, end, [("imported", fid, seq, x["length"])] if x["length"] else [])
        st.deleted += end - start
        st.inserted["imported"] += x["length"]
    for x in p["added"]:
        at = 0
        if x["after"] is not None:
            j = st.find(x["after"])
            if j is None:
                raise ChainError("statement_unknown", f"statement {x['after']} does not exist")
            at = j + 1
        if x["statement_id"] in st.used_ids:
            raise ChainError("statement_id_reused", f"statement id {x['statement_id']} was used before")
        if (x["content_hash"] is None) != (x["length"] == 0):
            raise ChainError("content_hash_mismatch", "content_hash must be null exactly when length is 0")
        _check_section(st, x["section_id"], x["section_ref"])
        st.sections.setdefault(x["section_id"], x["section_ref"])
        st.add(at, Statement(x["statement_id"], x["section_id"], [("imported", fid, seq, x["length"])] if x["length"] else []))
        st.used_ids.add(x["statement_id"])
        st.inserted["imported"] += x["length"]
    if not st.statements:
        raise ChainError("document_empty", "a capture.resync may not leave the document without a statement")


def _served(ev: Any) -> tuple[Any, str | None]:
    """An event as it was written but for what is withheld, and the hash the
    Ledger gives for it; any other event as it is, and None."""
    if not isinstance(ev, dict) or "withheld" not in ev:
        return ev, None
    w = _obj(ev["withheld"], "withheld", ("members", "event_hash"))
    _str(w["event_hash"], "hash", "withheld.event_hash")
    members = w["members"]
    if not isinstance(members, list) or not members or not all(isinstance(m, str) for m in members) or len(set(members)) != len(members):
        _fail("withheld.members", "is not a list of different places")
    unknown = [m for m in members if m not in WITHHELD_PLACES]
    if unknown:
        raise UnknownWithholding(f"withheld.members: {', '.join(unknown)[:200]} is not a place where this verifier knows an id may be withheld")
    for place in WITHHELD_PLACES:
        part, name = place.split(".")
        held = ev.get(part).get(name) if isinstance(ev.get(part), dict) else None
        marked = isinstance(held, str) and _RE["withheld_mark"].match(held) is not None
        if marked != (place in members):
            _fail(place, "holds a mark that withheld.members does not name" if marked else "is named as withheld and holds no mark")
    return {k: v for k, v in ev.items() if k != "withheld"}, w["event_hash"]


def validate_chain(events: list) -> ChainResult:
    """Apply the chain rules in the contract's order; stop at the first
    failure. A chain that breaks none but has something withheld is not ok
    either: its code is ``withheld`` and ``unread`` says why."""
    st = State()
    if not events:
        return ChainResult(False, 0, st, None, None, "empty", "no events were given: there is no chain to check")
    prev = None
    for i, ev in enumerate(events):
        try:
            ev, given = _served(ev)
            check_schema(ev)
        except SchemaError as exc:
            return ChainResult(False, i, st, i, ev.get("seq") if isinstance(ev, dict) else None, "schema", str(exc),
                               unknown_contract=isinstance(exc, UnknownContract), unknown_place=isinstance(exc, UnknownWithholding))
        try:
            _apply(st, ev, i, prev, given)
        except ChainError as exc:
            return ChainResult(False, i, st, i, ev["seq"], exc.code, exc.message)
        except (EncodingError, ValueError) as exc:
            return ChainResult(False, i, st, i, ev["seq"], "schema", str(exc))
        if given:
            st.withheld.append(ev["seq"])
            if (ev["payload"].get("authn") or {}).get("evidence"):
                st.unchecked_passkeys.append(ev["seq"])
        prev = ev
    if st.withheld:
        n = len(st.withheld)
        return ChainResult(False, len(events), st, st.withheld[0] - 1, st.withheld[0], "withheld",
                           f"the ledger withholds a person's id in {n} event{'s' if n > 1 else ''} (first at seq {st.withheld[0]}), so "
                           f"{'their hashes' if n > 1 else 'its hash'} cannot be computed again and what is shown of "
                           f"{'them' if n > 1 else 'it'} rests on the ledger's word"
                           + (f"; the passkey's signature at seq {', '.join(map(str, st.unchecked_passkeys))} could not be compared with its event"
                              if st.unchecked_passkeys else ""))
    return ChainResult(True, len(events), st)


def beyond(events: list, count: int) -> tuple[list[int], str | None]:
    """The sign events after the first ``count`` events of the list, by seq,
    and why the later events cannot be read as one chain with them, if they
    cannot. A document may be signed again: what a certificate covers ends at
    its own event, and what follows never counts against it."""
    result = validate_chain(events)
    if not result.ok and result.unread:
        return [], f"the events after seq {count} could not be checked in full: {result.unread}"
    if not result.ok:
        return [], f"the events after seq {count} do not follow the event contract: {result.code} at seq {result.seq}"
    return [e["seq"] for e in events[count:] if e["type"] == "sign"], None


def _percent(counts: dict, keys: list[str], total: int) -> dict:
    if total == 0:
        return {k: "0.0" for k in keys}
    floors = {k: counts[k] * 1000 // total for k in keys}
    rem = {k: counts[k] * 1000 - floors[k] * total for k in keys}
    for k in sorted(keys, key=lambda k: (-rem[k], keys.index(k)))[: 1000 - sum(floors.values())]:
        floors[k] += 1
    return {k: f"{floors[k] // 10}.{floors[k] % 10}" for k in keys}


def _block(runs: list, keys: list[str], index: int) -> dict:
    counts = dict.fromkeys(keys, 0)
    for r in runs:
        counts[r[index]] += r[3]
    total = sum(r[3] for r in runs)
    return {"total": total, "counts": counts, "percent": _percent(counts, keys, total)}


def authorship_map(st: State, seq: int, ehash: str) -> dict:
    """docs/AUTHORSHIP_MAP.md: the map of the state after event ``seq``."""
    statements = []
    for s in st.statements:
        runs = [{"origin": o, "fidelity": f, "seq": q, "length": n} for o, f, q, n in _norm(s.runs)]
        statements.append({"statement_id": s.statement_id, "section_id": s.section_id, "length": s.length, "runs": runs})
    sections, order = {}, []
    for s in st.statements:
        if s.section_id not in sections:
            order.append(s.section_id)
            sections[s.section_id] = {"statements": 0, "runs": []}
        sections[s.section_id]["statements"] += 1
        sections[s.section_id]["runs"] += s.runs
    all_runs = [r for s in st.statements for r in s.runs]
    return {
        "contract": "authorship-map/v0",
        "tenant_id": st.tenant_id,
        "doc_id": st.doc_id,
        "at": {"seq": seq, "event_hash": ehash},
        "unit": "unicode_code_point",
        "statements": statements,
        "sections": [{"section_id": sid, "section_ref": st.sections.get(sid), "statements": sections[sid]["statements"],
                      **_block(sections[sid]["runs"], ORIGINS, 0)} for sid in order],
        "document": _block(all_runs, ORIGINS, 0),
        "fidelity": _block(all_runs, FIDELITIES, 1),
        "activity": {"inserted": dict(st.inserted), "deleted": st.deleted},
    }


def verify(events: list, subject: str | None = None, checked_at: str | None = None):
    """A verdict for a whole chain: valid when every rule holds."""
    from .verdict import guarded

    return guarded("event-chain", "chain.rules", "event chain")(_verify_chain)(events, subject=subject, checked_at=checked_at)


def _verify_chain(events: list, subject: str | None = None, checked_at: str | None = None):
    from .verdict import Check, Outcome, Status, make_verdict

    result = validate_chain(events)
    first = events[0] if events and isinstance(events[0], dict) else {}
    subject = subject or f"event chain of document {first.get('doc_id')} (tenant {first.get('tenant_id')})"
    versions = sorted({e.get("contract") for e in events[: result.count] if isinstance(e, dict)} & set(CONTRACTS))
    named = " and ".join(versions) or CONTRACT
    if result.ok:
        checks = [Check("chain.rules", Status.PASS, f"all {result.count} events follow the {named} chain rules",
                        reasons=[f"head {result.head}", f"{len(result.state.sessions)} sessions"],
                        data={"code": None, "index": None, "head": result.head, "events": result.count, "versions": versions})]
    elif result.code == "empty":
        checks = [Check("chain.rules", Status.NOT_CHECKED, "no events were given: there is no chain to check",
                        reasons=[result.message], data={"code": "empty", "index": None})]
    elif result.code == "withheld":
        checks = [Check("chain.rules", Status.NOT_CHECKED,
                        f"the {result.count} events link up and break no rule, but {len(result.state.withheld)} of them could not be checked in full",
                        reasons=[result.message, "this is not a contradiction: the ledger may withhold a person's id that was used by mistake"],
                        data={"code": "withheld", "index": result.index, "withheld": result.state.withheld, "head": result.head})]
    elif result.unknown_contract:
        checks = [Check("chain.rules", Status.NOT_CHECKED,
                        f"event {result.index} (seq {result.seq}) {result.unknown}; "
                        f"the {result.index} events before it follow the chain rules",
                        reasons=[result.message or result.code, "a later verifier may read it: this is not a contradiction"],
                        data={"code": result.code, "index": result.index, "unknown_contract": True})]
    else:
        checks = [Check("chain.rules", Status.FAIL, f"event {result.index} (seq {result.seq}) breaks the rule '{result.code}'",
                        reasons=[result.message or result.code], data={"code": result.code, "index": result.index})]
    limits = ["that the events' times are true: they are the client's claims, and a chain re-signed with the client keys "
              "can move them consistently; only an anchor bounds when the chain existed",
              "anything about the text: the chain holds keyed hashes, checkable only with the document key and the text",
              "that the document was not written with AI assistance outside this environment"]
    statements = {
        Outcome.VALID: f"The {result.count} events form a {named} chain that follows every chain rule, ending in {result.head}.",
        Outcome.INVALID: f"The chain breaks the rule '{result.code}' at event {result.index} (seq {result.seq}).",
        Outcome.INDETERMINATE: ("No events were given, so there is no chain to check." if result.code == "empty" else
                                f"The chain could not be checked past event {result.index}: it {result.unknown}." if result.unknown_contract else
                                "The chain breaks no rule, but it could not be checked in full: "
                                "the ledger withholds a person's id in part of it." if result.code == "withheld" else "The chain could not be checked."),
    }
    return make_verdict("event-chain", subject, checks, statements, limits, checked_at)
