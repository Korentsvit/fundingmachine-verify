"""How a tenant's signing key handed over to the next, as ledger-certificate/v0.3 and record-certificate/v0.2 carry it.

fundingmachine-ledger docs/CERTIFICATE.md, Version 0.3, docs/RECORD_CERTIFICATE.md,
Version 0.2, and docs/KEYS.md, Rotating a tenant key, read 25 December 2026
from its pull request 162. A
certificate is signed with the tenant's active key. When that key replaced
another after the hour was sealed, the certificate names the key that signed
the hour's root and carries, in order, each ledger-key-event/v0 statement
that made the next key active, every one signed by the key it ends:
Ed25519 over the UTF-8 bytes of ``"ledger-key-event/v0:" + SHA-256(JCS(statement))``.

A handover signed at or after its signer's compromise does not count. The
certificate can only say what was known when it was issued, and a statement's
time is its signer's own word: whoever holds a leaked key can write an earlier
one. Only the ledger's answer about every key, the issuer's first, settles
that, so the keys are named for whoever can ask.
"""

from __future__ import annotations

import datetime as _dt
import re
from dataclasses import dataclass, field

from . import jcs
from .base58 import EncodingError, b64url_decode, ed25519_did_key
from .hashes import sha256
from .verdict import Check, Status

KEY_EVENT_CONTRACT = "ledger-key-event/v0"
MEMBERS = {"root_public_key", "events"}
EVENT = {"statement", "sig", "signer_compromised_at"}
STATEMENT = {"contract", "tenant_id", "key_id", "public_key", "event", "previous_key_id", "at"}
MOST = 64  # handovers in one certificate: a key replaced every month for five years and more
_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z", re.ASCII)


@dataclass
class Handover:
    problem: str | None = None
    root_key: bytes | None = None  # the key the root is checked under, once it is known to be the one the record names
    keys: list[dict] = field(default_factory=list)  # each earlier key: did, key_id, handed_over_at, compromised_at


def _time(value, what: str) -> _dt.datetime:
    if not isinstance(value, str) or not _TIME.fullmatch(value):
        raise ValueError(f"{what} is {value!r}, not a UTC time with milliseconds")
    try:
        return _dt.datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ValueError(f"{what} is {value!r}: {exc}") from exc


def _bytes(value, length: int, what: str) -> bytes:
    try:
        raw = b64url_decode(value) if isinstance(value, str) else b""
    except (EncodingError, ValueError) as exc:
        raise ValueError(f"{what}: {exc}") from exc
    if len(raw) != length:
        raise ValueError(f"{what} is not {length} bytes in base64url")
    return raw


def _members(value, want: set[str], what: str) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"{what} is missing")
    if set(value) != want:
        raise ValueError(f"{what} holds {', '.join(sorted(value)) or 'nothing'}, not exactly {', '.join(sorted(want))}")
    return value


def follow(handover, record: dict, issuer: bytes, issued_at, verify) -> Handover:
    """From the key that signed ``record`` to ``issuer``. ``verify(public, signature, message)`` checks Ed25519. The
    record's own signature is the caller's to check, under ``root_key``."""
    out = Handover()
    try:
        members = _members(handover, MEMBERS, "key_handover")
        events = members["events"]
        if not isinstance(events, list) or not events:
            raise ValueError("key_handover carries no key event")
        if len(events) > MOST:
            raise ValueError(f"key_handover carries {len(events)} key events, more than the {MOST} this verifier follows")
        if record.get("key_id") == sha256(issuer).hex():
            raise ValueError("the root is signed by the issuer's own key, so there is no handover to carry")
        public = _bytes(members["root_public_key"], 32, "root_public_key")
        if sha256(public).hex() != record.get("key_id"):
            raise ValueError("root_public_key is not the key the root record names")
        out.root_key = public
        after = _time((record.get("window") or {}).get("end"), "the end of the root's hour")
        for i, e in enumerate(events, 1):
            what = f"key event {i}"
            e = _members(e, EVENT, what)
            s = _members(e["statement"], STATEMENT, f"{what}'s statement")
            if s["contract"] != KEY_EVENT_CONTRACT or s["event"] != "activated":
                raise ValueError(f"{what} is not a {KEY_EVENT_CONTRACT} activation")
            if s["tenant_id"] != record.get("tenant_id"):
                raise ValueError(f"{what} is another tenant's")
            if s["previous_key_id"] != sha256(public).hex():
                raise ValueError(f"{what} does not follow the key before it")
            message = f"{KEY_EVENT_CONTRACT}:{sha256(jcs.dumps(s)).hex()}".encode("utf-8")
            if not verify(public, _bytes(e["sig"], 64, f"{what}'s signature"), message):
                raise ValueError(f"{what}'s signature does not verify under the key it ends")
            at = _time(s["at"], f"{what}'s time")
            if at < after:
                raise ValueError(f"{what}, at {s['at']}, is earlier than {'the end of the hour that key sealed' if i == 1 else 'the one before it'}")
            leaked = e["signer_compromised_at"]
            if leaked is not None and at >= _time(leaked, f"{what}'s signer_compromised_at"):
                raise ValueError(f"{what}, at {s['at']}, was signed by a key already reported compromised at {leaked}")
            new = _bytes(s["public_key"], 32, f"{what}'s public_key")
            if sha256(new).hex() != s["key_id"]:
                raise ValueError(f"{what}'s key_id is not its public key's")
            if s["key_id"] in {sha256(public).hex(), *(k["key_id"] for k in out.keys)}:
                raise ValueError(f"{what} brings back a key that was already replaced")
            out.keys.append({"did": ed25519_did_key(public), "key_id": sha256(public).hex(), "handed_over_at": s["at"], "compromised_at": leaked})
            public, after = new, at
        if public != issuer:
            raise ValueError("the last key event does not lead to the issuer's key")
        if after > _time(issued_at, "validFrom"):
            raise ValueError("the last key event is later than the certificate")
    except ValueError as exc:
        out.problem = str(exc)
    return out


RELIANCE = ("This relies on no earlier key having been in other hands when it handed over: each handover's time is its signer's own word, "
            "and only the ledger can say more.")


def note(handed: Handover, check_id: str) -> Check:
    """The earlier keys, named for whoever can ask the ledger about them."""
    n = len(handed.keys)
    return Check(check_id, Status.INFO,
                 f"the signing key was replaced {'once' if n == 1 else f'{n} times'} after that hour, and each key signed the next one in",
                 reasons=[f"{k['did']} handed over at {k['handed_over_at']}"
                          + (f"; the certificate says a leak of it was recorded later, at {k['compromised_at']}" if k["compromised_at"] else "")
                          for k in handed.keys]
                 + ["whether a key was the ledger's, or was reported leaked after the certificate was issued, only the ledger can say: ask it "
                    "about the issuer's key and each key above"],
                 relies_on=["no key in the handover was in other hands when it signed: each handover's time is its signer's own word"],
                 data={"keys": handed.keys})
