"""A small ledger-event/v0 writer for fixtures, written from the Provenance
Ledger session's docs/EVENT_CONTRACT.md.

It keeps the document's text (which never leaves a tenant: only its keyed
hashes go into events), signs each event with its session's Ed25519 key, and
writes the chains the conformance suite publishes: valid, tampered,
back-dated and re-ordered, among others. Keys come from published seeds: they
protect nothing.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import re
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from fmverify import jcs  # noqa: E402
from fmverify.ledger_events import REASONED  # noqa: E402


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def seed_key(seed: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed.encode()).digest())


def raw_public(k: Ed25519PrivateKey) -> bytes:
    return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def uuid_from(seed: str) -> str:
    h = bytearray(hashlib.sha256(seed.encode()).digest()[:16])
    h[6] = (h[6] & 0x0F) | 0x40
    h[8] = (h[8] & 0x3F) | 0x80
    x = h.hex()
    return f"{x[0:8]}-{x[8:12]}-{x[12:16]}-{x[16:20]}-{x[20:32]}"


def event_hash(ev: dict) -> str:
    return hashlib.sha256(jcs.dumps({k: v for k, v in ev.items() if k != "client_sig"})).hexdigest()


def sign_event(ev: dict, key: Ed25519PrivateKey) -> dict:
    ev = dict(ev)
    ev.pop("client_sig", None)
    h = event_hash(ev)
    ev["client_sig"] = {"alg": "ed25519", "key_id": hashlib.sha256(raw_public(key)).hexdigest(),
                        "sig": b64url(key.sign(f"{ev['contract']}:{h}".encode()))}
    return ev


class Writer:
    def __init__(self, name: str, tenant: str = "fixture"):
        self.name = name
        self.tenant = tenant
        self.doc_id = uuid_from(f"{name} document")
        self.doc_key = hashlib.sha256(f"{name} document key".encode()).digest()
        self.events: list[dict] = []
        self.statements: list[dict] = []  # {"statement_id", "section_id", "text"}
        self.sessions: dict[str, tuple[str, Ed25519PrivateKey]] = {}
        self.minute = 0
        self.texts: dict[int, str] = {}  # seq -> the text an event inserted (never leaves a tenant)
        self.extra: dict[int, dict] = {}  # seq -> more journal fields: resync texts, quotations, declarations
        self.contract = "ledger-event/v0"  # a writer may move to a later version mid-document
        self.why: tuple[str, str | None] | None = None  # v0.2: the reason given with each change while it is set, and its explanation
        self.signer_name: str | None = None

    def keyed(self, text: str) -> str:
        return hmac.new(self.doc_key, text.encode("utf-8"), hashlib.sha256).hexdigest()

    def doc_hash(self) -> str:
        view = [{"section_id": s["section_id"], "statement_id": s["statement_id"], "text": s["text"]} for s in self.statements]
        return hmac.new(self.doc_key, jcs.dumps(view), hashlib.sha256).hexdigest()

    def stmt(self, sid: str) -> dict:
        return next(s for s in self.statements if s["statement_id"] == sid)

    def emit(self, session: str, type_: str, actor: dict, range_: dict | None, content: str | None, payload: dict,
             fidelity: str = "live") -> dict:
        sid, key = self.sessions[session]
        self.minute += 1
        why = self.why if type_ in REASONED else None
        if why:
            payload = {**payload, "change_reason": {"code": why[0], "note_hash": None if why[1] is None else self.keyed(why[1])}}
        ev = {"contract": self.contract, "event_id": uuid_from(f"{self.name} event {len(self.events) + 1}"), "type": type_,
              "doc_id": self.doc_id, "tenant_id": self.tenant, "session_id": sid, "seq": len(self.events) + 1,
              "ts": f"2026-10-16T08:{self.minute // 60:02d}:{self.minute % 60:02d}.000Z" if self.minute < 3600 else "2026-10-16T08:59:59.000Z",
              "actor": actor, "range": range_, "content_hash": self.keyed(content) if content is not None else None,
              "doc_hash": self.doc_hash(), "prev_hash": event_hash(self.events[-1]) if self.events else "0" * 64,
              "capture_fidelity": fidelity, "payload": payload}
        ev = sign_event(ev, key)
        self.events.append(ev)
        if type_ in ("edit.insert", "edit.replace", "import.paste", "tool.generate", "tool.edit"):
            self.texts[ev["seq"]] = content if content is not None else ""
        if why and why[1] is not None:
            self.extra[ev["seq"]] = {"change_note": why[1]}
        return ev

    # Actors.
    person = {"kind": "human", "id": "person:0f1x"}
    tool = {"kind": "tool", "id": "tool:assistant-1", "tool_name": "Example Assistant", "model_id": "example-model-1"}

    def open(self, session: str, genesis: tuple[str, str, str | None] | None = None) -> dict:
        key = seed_key(f"{self.name} {session} key")
        self.sessions[session] = (uuid_from(f"{self.name} {session}"), key)
        payload = {"client": {"name": "fm-verify-fixture-writer", "version": "0.1.0"},
                   "client_key": {"alg": "ed25519", "public_key": b64url(raw_public(key))}}
        if genesis:
            sid, section, ref = genesis
            self.statements.append({"statement_id": sid, "section_id": section, "text": ""})
            payload["genesis"] = {"statement_id": sid, "section_id": section, "section_ref": ref,
                                  "key_commitment": hashlib.sha256(self.doc_key).hexdigest()}
        return self.emit(session, "session.open", self.person, None, None, payload)

    def close(self, session: str) -> dict:
        return self.emit(session, "session.close", self.person, None, None, {"reason": "user"})

    def _set(self, sid: str, start: int, end: int, new: str) -> str:
        s = self.stmt(sid)
        removed = s["text"][start:end]
        s["text"] = s["text"][:start] + new + s["text"][end:]
        return removed

    def insert(self, session: str, sid: str, at: int, text: str, fidelity: str = "live") -> dict:
        self._set(sid, at, at, text)
        return self.emit(session, "edit.insert", self.person, {"statement_id": sid, "start": at, "end": at}, text,
                         {"length": len(text)}, fidelity)

    def delete(self, session: str, sid: str, start: int, end: int) -> dict:
        removed = self._set(sid, start, end, "")
        return self.emit(session, "edit.delete", self.person, {"statement_id": sid, "start": start, "end": end}, removed, {})

    def replace(self, session: str, sid: str, start: int, end: int, text: str) -> dict:
        removed = self._set(sid, start, end, text)
        return self.emit(session, "edit.replace", self.person, {"statement_id": sid, "start": start, "end": end}, text,
                         {"length": len(text), "removed_hash": self.keyed(removed)})

    def paste(self, session: str, sid: str, at: int, text: str, fidelity: str = "live", source_kind: str = "web") -> dict:
        self._set(sid, at, at, text)
        ref = None if source_kind == "unknown" else self.keyed("https://example.org/page")
        return self.emit(session, "import.paste", self.person, {"statement_id": sid, "start": at, "end": at}, text,
                         {"length": len(text), "removed_hash": None, "source": {"kind": source_kind, "ref_hash": ref}},
                         fidelity)

    def generate(self, session: str, sid: str, at: int, text: str) -> dict:
        self._set(sid, at, at, text)
        return self.emit(session, "tool.generate", self.tool, {"statement_id": sid, "start": at, "end": at}, text,
                         {"length": len(text), "removed_hash": None, "prompt_hash": self.keyed("prompt"), "accepted_by": "person:0f1x"},
                         "tool_report")

    def tool_edit(self, session: str, sid: str, start: int, end: int, text: str) -> dict:
        removed = self._set(sid, start, end, text)
        return self.emit(session, "tool.edit", self.tool, {"statement_id": sid, "start": start, "end": end}, text or None,
                         {"length": len(text), "removed_hash": self.keyed(removed), "prompt_hash": None, "accepted_by": "person:0f1x"},
                         "tool_report")

    def move(self, session: str, sid: str, start: int, end: int, to_sid: str, offset: int) -> dict:
        moved = self._set(sid, start, end, "")
        self._set(to_sid, offset, offset, moved)
        return self.emit(session, "edit.move", self.person, {"statement_id": sid, "start": start, "end": end}, moved,
                         {"to": {"statement_id": to_sid, "offset": offset}})

    def split(self, session: str, sid: str, at: int, new_sid: str, section: str | None = None, ref: str | None = None) -> dict:
        s = self.stmt(sid)
        tail = s["text"][at:]
        s["text"] = s["text"][:at]
        idx = self.statements.index(s)
        self.statements.insert(idx + 1, {"statement_id": new_sid, "section_id": section or s["section_id"], "text": tail})
        return self.emit(session, "statement.split", self.person, {"statement_id": sid, "start": at, "end": at}, None,
                         {"new_statement_id": new_sid, "section_id": section, "section_ref": ref})

    def merge(self, session: str, sid: str, merged: str) -> dict:
        s, m = self.stmt(sid), self.stmt(merged)
        at = len(s["text"])
        s["text"] += m["text"]
        self.statements.remove(m)
        return self.emit(session, "statement.merge", self.person, {"statement_id": sid, "start": at, "end": at}, None,
                         {"merged_statement_id": merged})

    def bind(self, session: str, sid: str, start: int, end: int, binding: str) -> dict:
        span = self.stmt(sid)["text"][start:end]
        return self.emit(session, "evidence.bind", self.person, {"statement_id": sid, "start": start, "end": end}, span,
                         {"binding_id": uuid_from(f"{self.name} binding {binding}"),
                          "source": {"ref": "url:https://example.org/source", "visibility": "public"},
                          "date": {"kind": "retrieved", "value": "2026-10-15"}, "licence": "CC-BY-4.0",
                          "page_hash": hashlib.sha256(b"source page").hexdigest(),
                          "quoted_span": {"quote_hash": hashlib.sha256(b"quoted passage").hexdigest(), "locator": "paragraph 2"}})

    def unbind(self, session: str, binding: str) -> dict:
        return self.emit(session, "evidence.unbind", self.person, None, None,
                         {"binding_id": uuid_from(f"{self.name} binding {binding}"), "reason": "superseded"})

    DECLARATION = "I declare this is how the document was written."

    def sign(self, session: str, exported: bytes, media_type: str = "text/plain", meaning: str | None = None,
             signer_name: str | None = None) -> dict:
        payload = {"exported": {"sha256": hashlib.sha256(exported).hexdigest(), "media_type": media_type, "byte_length": len(exported)},
                   "declaration_hash": self.keyed(self.DECLARATION)}
        if meaning is not None:
            payload["meaning"] = meaning
        if signer_name is not None:
            payload["signer_name_hash"] = self.keyed(signer_name)
            self.signer_name = signer_name
        ev = self.emit(session, "sign", self.person, None, None, payload)
        self.extra[ev["seq"]] = {"quote_text": self.DECLARATION}
        return ev

    def resync(self, session: str, removed: tuple = (), changed: tuple = (), added: tuple = ()) -> dict:
        """ledger-event/v0.1: changes made while capture was off, applied
        removed, then changed (sid, start, end, text), then added (sid,
        after, section, ref, text), each in order."""
        payload: dict = {"removed": [], "changed": [], "added": []}
        removed_texts, texts = [], []
        for sid in removed:
            s = self.stmt(sid)
            removed_texts.append(s["text"])
            payload["removed"].append({"statement_id": sid, "removed_hash": self.keyed(s["text"])})
            self.statements.remove(s)
        for sid, start, end, text in changed:
            old = self._set(sid, start, end, text)
            payload["changed"].append({"statement_id": sid, "start": start, "end": end, "removed_hash": self.keyed(old) if end > start else None,
                                       "length": len(text), "content_hash": self.keyed(text) if text else None})
            texts.append(text)
        for sid, after, section, ref, text in added:
            at = 0 if after is None else self.statements.index(self.stmt(after)) + 1
            self.statements.insert(at, {"statement_id": sid, "section_id": section, "text": text})
            payload["added"].append({"statement_id": sid, "after": after, "section_id": section, "section_ref": ref,
                                     "length": len(text), "content_hash": self.keyed(text) if text else None})
            texts.append(text)
        ev = self.emit(session, "capture.resync", self.person, None, None, payload, "reconstructed")
        self.extra[ev["seq"]] = {"resync_text": {"removed": removed_texts, "changed_and_added": texts}}
        return ev

    def journal(self) -> dict:
        """The tenant's journal: the document key and every text behind a keyed hash."""
        seqs = sorted(set(self.texts) | set(self.extra))
        out = {"doc_key_hex": self.doc_key.hex(),
               "steps": [{"seq": n, **({"content_text": self.texts[n]} if n in self.texts else {}), **self.extra.get(n, {})} for n in seqs]}
        if self.signer_name is not None:
            out["signer_name"] = self.signer_name
        return out


EXPORTED = b"FundingMachine verifier fixture: an exported document, as signed.\n"


def basic_chain() -> Writer:
    """Two sessions, every event type: typing, paste, tool generation and edit,
    replace, delete, move, a split into a second section, evidence bound and
    unbound, a merge, a snapshot-diff insert, and the signature."""
    w = Writer("fm-verify chain")
    w.open("s1", ("st-1", "approach", "call:example/approach"))
    w.insert("s1", "st-1", 0, "We will measure the effect on twelve sites.")
    w.split("s1", "st-1", 43, "st-2")
    w.paste("s1", "st-2", 0, " Prior work found a small effect.")
    w.generate("s1", "st-2", 33, " The design follows a stepped wedge.")
    w.tool_edit("s1", "st-2", 34, 37, "Its")
    w.replace("s1", "st-1", 32, 38, "fifteen")
    w.delete("s1", "st-1", 0, 3)
    w.insert("s1", "st-1", 0, "Our team")
    w.move("s1", "st-1", 0, 9, "st-2", 0)
    w.bind("s1", "st-2", 9, 41, "b1")
    w.bind("s1", "st-2", 0, 9, "b2")
    w.unbind("s1", "b2")
    w.close("s1")
    w.open("s2")
    w.split("s2", "st-2", 41, "st-3", "team", "call:example/team")
    w.insert("s2", "st-3", 0, "The lead has run two such trials.", fidelity="snapshot_diff")
    w.merge("s2", "st-1", "st-2")
    w.insert("s2", "st-1", 0, "In short: ")
    w.sign("s2", EXPORTED)
    return w


def v01_chain(resync_first: bool = True, empty_document: bool = False, close: bool = True) -> Writer:
    """Begun under v0, resumed under v0.1 after changes made while capture
    was off: a capture.resync (a statement removed, one changed, one added),
    a paste of unknown source, and a sign with its meaning and the keyed hash
    of the signer's printed name (a fictional name)."""
    w = Writer("fm-verify chain v0.1")
    w.open("s1", ("st-1", "approach", "call:example/approach"))
    w.insert("s1", "st-1", 0, "We will measure the effect on twelve sites.")
    w.split("s1", "st-1", 43, "st-2")
    w.insert("s1", "st-2", 0, "The design is a stepped wedge.")
    w.bind("s1", "st-2", 0, 10, "b1")
    w.close("s1")
    w.contract = "ledger-event/v0.1"
    w.open("s2")
    if not resync_first:
        w.insert("s2", "st-1", 0, "Plan: ")
    if empty_document:
        w.resync("s2", removed=("st-1", "st-2"))
        return w
    w.resync("s2", removed=("st-2",), changed=(("st-1", 43, 43, " Each site enrols forty people."),),
             added=(("st-3", "st-1", "team", "call:example/team", "The lead has run two such trials."),))
    w.paste("s2", "st-3", 0, "Note: ", source_kind="unknown")
    w.sign("s2", EXPORTED, meaning="authorship", signer_name="Alex Example")
    if close:
        w.close("s2")
    return w


def v02_chain() -> Writer:
    """Signed under v0.1, then changed under v0.2 with a reason for each change, and signed again."""
    w = Writer("fm-verify chain v0.2")
    w.contract = "ledger-event/v0.1"
    w.open("s1", ("st-1", "approach", "call:example/approach"))
    w.insert("s1", "st-1", 0, "We will measure the effect on twelve sites.")
    w.bind("s1", "st-1", 0, 42, "b1")
    w.sign("s1", EXPORTED, meaning="authorship")
    w.close("s1")
    w.contract = "ledger-event/v0.2"
    w.open("s2")
    w.why = ("not_known", None)
    w.resync("s2", changed=(("st-1", 43, 43, " Each site enrols forty people."),))
    w.why = ("correction", None)
    w.replace("s2", "st-1", 32, 38, "fifteen")
    w.why = ("new_evidence", None)
    w.unbind("s2", "b1")
    w.why = ("other", "The adviser found the sentence too long.")
    w.tool_edit("s2", "st-1", 0, 7, "We")
    w.why = None
    w.sign("s2", EXPORTED, meaning="authorship")
    w.close("s2")
    return w


def resign(ev: dict, key: Ed25519PrivateKey) -> dict:
    return sign_event(ev, key)


def rechain(events: list[dict], keys: dict[str, Ed25519PrivateKey]) -> list[dict]:
    """Renumber, relink and re-sign a list of events, as an attacker holding the client keys could."""
    out = []
    for i, ev in enumerate(events):
        ev = dict(ev)
        ev["seq"] = i + 1
        ev["prev_hash"] = event_hash(out[-1]) if out else "0" * 64
        out.append(sign_event(ev, keys[ev["session_id"]]))
    return out


def build(fix: Path) -> Writer:
    out = fix / "chain"
    if out.exists():
        import shutil

        shutil.rmtree(out)
    out.mkdir(parents=True)
    w = basic_chain()
    keys = {sid: key for sid, key in w.sessions.values()}
    events = w.events

    def case(name: str, evs: list[dict], expected: dict) -> None:
        if expected["outcome"] == "invalid":
            expected = {**expected, "failing": ["chain.rules"]}
        d = out / name
        d.mkdir()
        (d / "events.json").write_text(json.dumps({"contract": "ledger-event/v0", "events": evs}, indent=1) + "\n", encoding="utf-8")
        (d / "expected.json").write_text(json.dumps(expected, indent=1) + "\n", encoding="utf-8")

    case("valid", events, {"description": "Two sessions, every event type, ending in a sign event", "outcome": "valid",
                           "head": event_hash(events[-1]), "events": len(events)})

    t = copy.deepcopy(events)
    t[4]["content_hash"] = w.keyed(" The design follows a parallel design.")
    case("tampered-content", t, {"description": "A tool event's content hash changed after signing", "outcome": "invalid",
                                 "index": 4, "code": "bad_signature"})

    t = copy.deepcopy(events)
    t[4]["actor"] = dict(Writer.person)
    case("tool-relabelled-as-person", t, {"description": "Tool-generated text relabelled as typed by a person", "outcome": "invalid",
                                          "index": 4, "code": "schema"})

    t = copy.deepcopy(events)
    t[6] = resign(dict(t[6], ts="2026-10-16T07:59:00.000Z"), keys[t[6]["session_id"]])
    t = t[:7] + rechain_tail(t[6], t[7:], keys)
    case("back-dated-event", t, {"description": "One event re-signed with a time before its predecessor", "outcome": "invalid",
                                 "index": 6, "code": "ts_backwards"})

    shifted = rechain([dict(e, ts=e["ts"].replace("2026-10-16T08", "2026-10-15T08")) for e in events], keys)
    case("back-dated-consistently", shifted,
         {"description": "Every event moved a day earlier and re-signed with the client keys: the chain alone cannot tell; only an anchor bounds its time",
          "outcome": "valid", "head": event_hash(shifted[-1]), "events": len(shifted)})

    t = copy.deepcopy(events)
    t[2], t[3] = t[3], t[2]
    case("re-ordered", t, {"description": "Two events swapped", "outcome": "invalid", "index": 2, "code": "seq_gap"})

    swapped = events[:2] + [events[3], events[2]] + events[4:]
    case("re-ordered-and-re-signed", rechain(swapped, keys),
         {"description": "Two events swapped, renumbered, relinked and re-signed: the paste now lands in a statement not yet split off",
          "outcome": "invalid", "index": 2, "code": "statement_unknown"})

    t = copy.deepcopy(events)
    del t[9]
    case("event-dropped", t, {"description": "One event removed", "outcome": "invalid", "index": 9, "code": "seq_gap"})

    t = copy.deepcopy(events)
    t[16] = resign(dict(t[16], session_id=t[0]["session_id"]), keys[t[0]["session_id"]])
    t = t[:17] + rechain_tail(t[16], t[17:], keys)
    case("after-session-close", t, {"description": "An event in the first session after it was closed", "outcome": "invalid",
                                    "index": 16, "code": "session_closed"})

    t = copy.deepcopy(events)
    t[1] = resign(t[1], keys[events[15]["session_id"]])
    case("signed-with-another-sessions-key", t, {"description": "An event signed with the second session's key", "outcome": "invalid",
                                                  "index": 1, "code": "key_mismatch"})

    disclosure = {"doc_key_hex": w.doc_key.hex(), "steps": [{"seq": s, "content_text": t} for s, t in sorted(w.texts.items())]}

    def disclosure_case(name: str, disc: dict, expected: dict) -> None:
        case(name, events, expected)
        (out / name / "disclosure.json").write_text(json.dumps(disc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        exp = json.loads((out / name / "expected.json").read_text())
        exp["disclosure"] = "disclosure.json"
        if exp["outcome"] == "invalid":
            exp["failing"] = expected.get("failing", [])
        (out / name / "expected.json").write_text(json.dumps(exp, indent=1) + "\n", encoding="utf-8")

    disclosure_case("disclosure-valid", disclosure,
                    {"description": "The document key and the inserted texts, disclosed: every keyed hash in the chain is reproduced",
                     "outcome": "valid"})
    altered = copy.deepcopy(disclosure)
    altered["steps"][0]["content_text"] = altered["steps"][0]["content_text"].replace("twelve", "eleven")
    disclosure_case("disclosure-altered-text", altered,
                    {"description": "One disclosed text differs by a word from what the chain recorded", "outcome": "invalid",
                     "failing": ["disclosure.replay"]})
    disclosure_case("disclosure-wrong-key", dict(disclosure, doc_key_hex="11" * 32),
                    {"description": "A key other than the one committed at genesis", "outcome": "invalid", "failing": ["disclosure.key"]})
    twice = copy.deepcopy(disclosure)
    twice["steps"].insert(0, dict(altered["steps"][0]))
    disclosure_case("disclosure-step-twice", twice,
                    {"description": ("Two texts for one event, the first altered and the second as recorded: a reader cannot tell "
                                     "which was disclosed, and only one could be checked"), "outcome": "invalid",
                     "failing": ["disclosure.steps"]})
    extra = copy.deepcopy(disclosure)
    extra["steps"] += [{"seq": 3, "content_text": "Text a statement split never carries."},
                       {"seq": 99, "content_text": "Text for an event the chain does not have."}]
    disclosure_case("disclosure-text-no-hash-covers", extra,
                    {"description": ("Every recorded text reproduces its hash, but the disclosure also carries text for a split and "
                                     "for an event the chain lacks: a warning naming both, since no hash covers them"),
                     "outcome": "valid", "warning": ["disclosure.unused"]})

    t = copy.deepcopy(events)
    t[1] = dict(t[1], payload=dict(t[1]["payload"], text="We will measure the effect on twelve sites."))
    case("text-in-payload", t, {"description": "An event carrying the text itself: text never leaves the tenant", "outcome": "invalid",
                                "index": 1, "code": "schema"})

    case("empty", [], {"description": "No events at all: there is no chain to check (the contract's code: empty)",
                        "outcome": "indeterminate", "code": "empty"})

    # Pairs (the Ledger conformance suite's CS-22): one event breaking two rules is reported with the code of the
    # rule listed first in the contract's chain rules table.
    for p in rule_pairs(events, keys):
        case(p["name"], p["both"], {"description": p["description"], "outcome": "invalid", "index": p["index"],
                                    "code": p["first"], "breaks": [p["first"], p["second"]]})

    # ledger-event/v0.1.
    def v01_case(name: str, wr: Writer, expected: dict, evs: list | None = None) -> None:
        evs = evs if evs is not None else wr.events
        if expected["outcome"] == "invalid":
            expected = {**expected, "failing": ["chain.rules"]}
        d = out / name
        d.mkdir()
        (d / "events.json").write_text(json.dumps({"contract": "ledger-event/v0.1", "events": evs}, indent=1) + "\n", encoding="utf-8")
        (d / "expected.json").write_text(json.dumps(expected, indent=1) + "\n", encoding="utf-8")

    v1 = v01_chain()
    v01_case("v01-resync-valid", v1, {"description": ("Begun under v0, resumed under v0.1: a capture.resync records what changed "
                                                      "while capture was off; a paste of unknown source; a sign with its meaning and "
                                                      "the keyed hash of the signer's name"),
                                      "outcome": "valid", "head": event_hash(v1.events[-1]), "events": len(v1.events)})
    late = v01_chain(resync_first=False)
    v01_case("v01-resync-not-first", late, {"description": "A capture.resync after another event of its session",
                                            "outcome": "invalid", "code": "resync_not_first",
                                            "index": next(i for i, e in enumerate(late.events) if e["type"] == "capture.resync")})
    emptied = v01_chain(empty_document=True)
    v01_case("v01-resync-empties-document", emptied, {"description": "A capture.resync that removes every statement",
                                                      "outcome": "invalid", "index": len(emptied.events) - 1, "code": "document_empty"})
    later = copy.deepcopy(v1.events)
    v1_keys = {sid: key for sid, key in v1.sessions.values()}
    later[-1] = resign(dict(later[-1], contract="ledger-event/v0.99"), v1_keys[later[-1]["session_id"]])
    v01_case("v01-unknown-contract", v1, {"description": ("The last event names ledger-event/v0.99, a version this verifier does not "
                                                          "read: indeterminate, not invalid"),
                                          "outcome": "indeterminate", "index": len(later) - 1, "code": "schema"}, evs=later)

    def v01_disclosure(name: str, disc: dict, expected: dict, wr: Writer = v1) -> None:
        v01_case(name, wr, expected)
        (out / name / "disclosure.json").write_text(json.dumps(disc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        exp = json.loads((out / name / "expected.json").read_text())
        exp["disclosure"] = "disclosure.json"
        exp["failing"] = expected.get("failing", [])
        (out / name / "expected.json").write_text(json.dumps(exp, indent=1) + "\n", encoding="utf-8")

    v01_disclosure("disclosure-v01-valid", v1.journal(),
                   {"description": ("The journal of the v0.1 chain: the resync's texts, the declaration and the signer's name "
                                    "reproduce every keyed hash"), "outcome": "valid"})
    renamed = copy.deepcopy(v1.journal())
    renamed["signer_name"] = "Alex Exemple"
    v01_disclosure("disclosure-v01-wrong-signer-name", renamed,
                   {"description": "The journal names the signer differently from the name the sign event's hash covers",
                    "outcome": "invalid", "failing": ["disclosure.replay"]})

    # ledger-event/v0.2, read since 0.6.0: a reason with every change after a signature.
    v2 = v02_chain()
    at = {t: next(i for i, e in enumerate(v2.events) if e["type"] == t) for t in ("edit.replace", "tool.edit")}
    v2_keys = {sid: key for sid, key in v2.sessions.values()}
    v01_case("v02-reasons-valid", v2, {"description": ("Signed, then changed and signed again under v0.2: each change after the first "
                                                       "signature carries a reason, one with the keyed hash of an explanation"),
                                       "outcome": "valid", "since": "0.6.0", "head": event_hash(v2.events[-1]), "events": len(v2.events)})
    for name, i, reason, code, what in (
            ("v02-reason-missing", at["edit.replace"], None, "change_reason_missing", "A change after the signature that gives no reason"),
            ("v02-reason-in-words", at["tool.edit"], {"code": "other", "note_hash": "the adviser asked"}, "schema",
             "A reason written in words, which would leave the tenant")):
        p = {k: v for k, v in v2.events[i]["payload"].items() if k != "change_reason"}
        v01_case(name, v2, {"description": what, "outcome": "invalid", "since": "0.6.0", "index": i, "code": code},
                 evs=_changed(v2.events, v2_keys, i, {"payload": p if reason is None else {**p, "change_reason": reason}}))
    v01_case("v02-reason-under-v0.1", v2, {"description": "An event of v0.1 that carries a reason, which only v0.2 defines", "outcome": "invalid", "since": "0.6.0",
                                           "index": at["edit.replace"], "code": "schema"},
             evs=_changed(v2.events, v2_keys, at["edit.replace"], {"contract": "ledger-event/v0.1"}))
    v01_disclosure("disclosure-v02-valid", v2.journal(), {"description": "The journal of the v0.2 chain, the explanation of a change with it",
                                                          "outcome": "valid", "since": "0.6.0"}, v2)
    told = copy.deepcopy(v2.journal())
    next(s for s in told["steps"] if "change_note" in s)["change_note"] = "The funder asked for it."
    v01_disclosure("disclosure-v02-another-explanation", told, {"description": "The journal explains a change differently from what the event's hash covers",
                                                                "outcome": "invalid", "since": "0.6.0", "failing": ["disclosure.replay"]}, v2)
    return w


def rechain_tail(prev: dict, tail: list[dict], keys: dict) -> list[dict]:
    out, last = [], prev
    for ev in tail:
        ev = sign_event(dict(ev, prev_hash=event_hash(last)), keys[ev["session_id"]])
        out.append(ev)
        last = ev
    return out


def _changed(events: list[dict], keys: dict, i: int, fields: dict, key_id: str | None = None) -> list[dict]:
    """Event i with some fields changed and re-signed with its own session's key, the events after it relinked:
    nothing breaks but what the changed fields break. With ``key_id``, the signature names another key."""
    t = copy.deepcopy(events)
    key = keys[t[i]["session_id"]]
    ev = sign_event({**t[i], **fields}, key)
    if key_id:
        ev["client_sig"] = dict(ev["client_sig"], key_id=key_id)
    return t[:i] + [ev] + rechain_tail(ev, t[i + 1:], keys)


def rule_pairs(events: list[dict], keys: dict) -> list[dict]:
    """The chains in which one event breaks two rules of the contract's chain rules table (the Ledger conformance
    suite's CS-22, its CT-02 pairs and the Ledger's own order test), each with the chains breaking one rule alone.

    Each pair gives ``both`` (the fixture), ``first_only`` and ``second_only``: ``first`` is the code of the rule
    listed first in the table, the one a verifier must report for ``both``."""
    e1 = events[1]
    year_back = re.sub(r"^(\d{4})", lambda m: str(int(m.group(1)) - 1), e1["ts"])
    duplicate = {"event_id": e1["event_id"]}
    pairs = []

    def pair(first: str, second: str, i: int, what: str, a: dict, b: dict, both: dict | None = None,
             key_a: str | None = None, key_b: str | None = None) -> None:
        both = both if both is not None else {**a, **b}
        pairs.append({
            "name": f"pair-{first.replace('_', '-')}-over-{second.replace('_', '-')}",
            "description": f"One event breaks two rules, {first} and {second}: {what}; the rule listed first in the contract's "
                           f"table gives the code",
            "index": i, "first": first, "second": second,
            "both": _changed(events, keys, i, both, key_a or key_b),
            "first_only": _changed(events, keys, i, a, key_a),
            "second_only": _changed(events, keys, i, b, key_b),
        })

    # CT-02: a repeated event_id (the table's sixth row) with each of the five rows before it.
    pair("schema", "event_id_duplicate", 2, "a type the schema does not know, and an event_id already used", {"type": "x"}, duplicate)
    pair("seq_gap", "event_id_duplicate", 2, "seq 9 after seq 2, and an event_id already used", {"seq": 9}, duplicate)
    pair("prev_hash_mismatch", "event_id_duplicate", 2, "a prev_hash of 64 zeros, and an event_id already used",
         {"prev_hash": "0" * 64}, duplicate)
    pair("ts_backwards", "event_id_duplicate", 2, "a time a year before the previous event's, and an event_id already used",
         {"ts": year_back}, duplicate)
    pair("doc_mismatch", "event_id_duplicate", 2, "another document's doc_id, and an event_id already used",
         {"doc_id": "11111111-1111-4111-8111-111111111111"}, duplicate)
    # The Ledger's order test: the same rules met by other events.
    opened = events[14]
    pair("key_mismatch", "session_reopened", 14, "a session.open that reopens the closed first session, signed under a key_id "
         "that is not its session's", {}, {"session_id": events[0]["session_id"]},
         key_a=hashlib.sha256(b"another key").hexdigest())
    merge = events[17]
    pair("range_not_empty", "merge_not_adjacent", 17, "a merge with a non-empty range, joining a statement that is not the "
         "next one", {"range": dict(merge["range"], start=0, end=1)},
         {"payload": dict(merge["payload"], merged_statement_id="st-3")},
         both={"range": dict(merge["range"], start=0, end=1), "payload": dict(merge["payload"], merged_statement_id="st-3")})
    edit = events[5]
    pair("statement_unknown", "range_empty", 5, "a tool.edit in a statement that does not exist, over an empty range",
         {"range": dict(edit["range"], statement_id="st-9")}, {"range": dict(edit["range"], end=edit["range"]["start"])},
         both={"range": dict(edit["range"], statement_id="st-9", end=edit["range"]["start"])})
    split = events[2]
    pair("statement_id_reused", "range_not_empty", 2, "a split naming a statement id already used, over a non-empty range",
         {"payload": dict(split["payload"], new_statement_id="st-1")}, {"range": dict(split["range"], end=split["range"]["start"] + 1)},
         both={"payload": dict(split["payload"], new_statement_id="st-1"),
               "range": dict(split["range"], end=split["range"]["start"] + 1)})
    assert opened["type"] == "session.open" and merge["type"] == "statement.merge"
    assert edit["type"] == "tool.edit" and split["type"] == "statement.split"
    return pairs
