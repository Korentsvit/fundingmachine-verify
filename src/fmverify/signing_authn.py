"""What a signer executed to sign, in a ledger-event/v0.3 sign event.

Written from the Provenance Ledger session's docs/EVENT_CONTRACT.md,
"Authentication at signing" (read 26 December 2026 in its pull request 190 at 8e7773f),
not from its code. A passkey signs the hash of the very event, so whoever
holds the event can check it, with no word from the client or the ledger.
The checks were compared with Web Authentication Level 2, sections 6.1 and
7.2 (W3C's repository github.com/w3c/webauthn, tag PR-L2-2021-04-08, read 26
December 2026). What needs the site's own records stays with the company and
its ledger: whose passkey it is, which sites it allows, and the signature
counter. Without a passkey the components are what the capture client reports.
"""

from __future__ import annotations

import json
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from . import jcs
from .base58 import b64url_decode, b64url_encode
from .hashes import sha256

COMPONENTS = ("identification_code", "password", "one_time_code", "passkey", "user_verification", "biometric")
EVIDENCE = ("kind", "credential_id", "public_key", "authenticator_data", "client_data", "signature")
SPKI_P256 = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")  # and the 65 bytes of the point
PRESENT, VERIFIED = 0x01, 0x04  # flags in byte 32 of the authenticator data
INVALID, MISSING = "signing_evidence_invalid", "signing_components_missing"


def challenge(ev: dict) -> bytes:
    """What the passkey is asked to sign: the event's hash without
    ``client_sig`` and with ``evidence`` null."""
    p = ev["payload"]
    return sha256(jcs.dumps({**{k: v for k, v in ev.items() if k != "client_sig"},
                             "payload": {**p, "authn": {**p["authn"], "evidence": None}}}))


def client_data(evidence: dict) -> dict | None:
    """What the browser says the passkey was asked, or None if it is no JSON object."""
    def refuse(name):
        raise ValueError(name)
    try:
        # Web Authentication Level 2, section 7.2: a leading byte order mark is stripped.
        said = json.loads(b64url_decode(evidence["client_data"]).decode("utf-8-sig", "replace"), parse_constant=refuse)
    except (ValueError, RecursionError):
        return None
    return said if isinstance(said, dict) else None


# An origin as a browser writes it (scheme, host, a port only where it is not the scheme's own), and nothing after it.
_ORIGIN = re.compile(r"(?:https://(?![^/]*:443$)|http://(?![^/]*:80$))([a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.?)(?::[1-9][0-9]{0,4})?")


def _of_site(rp_id_hash: bytes, origin) -> bool:
    """Whether a passkey belongs to the host in the client data or to a
    domain above it: it signs the SHA-256 of that domain."""
    m = _ORIGIN.fullmatch(origin) if isinstance(origin, str) else None
    labels = m[1].split(".") if m else []
    return any(sha256(".".join(labels[i:]).encode()) == rp_id_hash for i in range(len(labels)))


def _passkey(ev: dict, evidence: dict, says_verified: bool, hashable: bool) -> str | None:
    """Why the passkey's own signature does not hold, or None."""
    try:
        der, data = b64url_decode(evidence["public_key"]), b64url_decode(evidence["authenticator_data"])
        raw, sig = b64url_decode(evidence["client_data"]), b64url_decode(evidence["signature"])
    except ValueError:
        return "a value of the passkey's signature is not base64url"
    if len(der) != 91 or not der.startswith(SPKI_P256) or b64url_encode(der) != evidence["public_key"]:
        return "public_key is not a P-256 key as SubjectPublicKeyInfo"
    try:
        key = serialization.load_der_public_key(der)
    except ValueError:
        return "public_key is not a point of P-256"
    if len(data) < 37:
        return "authenticator_data is shorter than its fixed part"
    said = client_data(evidence)
    if said is None:
        return "client_data is not a JSON object"
    if said.get("type") != "webauthn.get":
        return "client_data is not of a sign-in with a passkey"
    if hashable and said.get("challenge") != b64url_encode(challenge(ev)):
        return "the passkey signed another event"
    if not _of_site(data[:32], said.get("origin")):
        return "the passkey is not one of the site in client_data"
    if not data[32] & PRESENT:
        return "the authenticator did not test that a person was present"
    if bool(data[32] & VERIFIED) != says_verified:
        return "user_verification is not what the authenticator says"
    try:
        key.verify(sig, data + sha256(raw), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return "the passkey's signature does not verify"
    return None


def problem(ev: dict, continued: bool, hashable: bool = True) -> tuple[str, str] | None:
    """The code and reason why a sign event's authentication does not hold,
    or None. ``continued``: the same person already signed in this session
    under v0.3. ``hashable``: False when something in the event is withheld,
    so that the event the passkey signed cannot be hashed again."""
    a = ev["payload"]["authn"]
    has, evidence = set(a["components"]), a["evidence"]
    if ("passkey" in has) != (evidence is not None):
        return INVALID, "the component passkey and the passkey's signature come together"
    if evidence is None and "user_verification" in has:
        return INVALID, "user_verification is what a passkey's signature says, and there is none"
    if evidence is not None:
        why = _passkey(ev, evidence, "user_verification" in has, hashable)
        if why:
            return INVALID, why
    if "biometric" in has:
        return None
    if not continued and len(has) < 2:
        return MISSING, "a person's first signature in a session is made with at least two components"
    if has == {"identification_code"}:
        return MISSING, "an identification code alone is no signature: others know it"
    return None
