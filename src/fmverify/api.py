"""One entry point for pages and programs: a JSON request in, a verdict out.

``verify(request)`` reads nothing from disk and opens no connection. Every
input travels in the request, binary data as base64. It runs wherever
Python and the ``cryptography`` library run, including a browser under
Pyodide, so a hosted page can run the same code as the command line.

The request shape is documented in ``docs/API.md``. The answer is the
verdict as ``Verdict.to_dict()`` gives it, or ``{"api": ..., "error": ...}``
when the request itself is malformed.
"""

from __future__ import annotations

import base64
import binascii
import json
from pathlib import PurePosixPath
from typing import Any

from . import __version__, anchors, certificate, ledger_events, merkle, ots, pki, rfc3161
from .bitcoin import NETWORKS, HeaderChain, HeaderError, HeaderSet, HeaderSource
from .verdict import ANCHOR_LIMITS, Check, Outcome, Status, make_verdict

API = "fm-verify/0"


class RequestError(ValueError):
    pass


def _b64(value: Any, what: str) -> bytes:
    if not isinstance(value, str):
        raise RequestError(f"{what} must be a base64 string")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise RequestError(f"{what} is not base64") from exc


def _hex(value: Any, what: str, length: int | None = None) -> bytes:
    if not isinstance(value, str):
        raise RequestError(f"{what} must be a hex string")
    try:
        b = bytes.fromhex(value)
    except ValueError as exc:
        raise RequestError(f"{what} is not hex") from exc
    if length is not None and len(b) != length:
        raise RequestError(f"{what} is {len(b)} bytes, not {length}")
    return b


def _sources(req: dict) -> list[HeaderSource]:
    network = NETWORKS[req.get("network", "mainnet")]
    min_work = req.get("min_work_bits")
    out: list[HeaderSource] = []
    for i, h in enumerate(req.get("headers", [])):
        name = h.get("name") or f"headers[{i}]"
        try:
            if h.get("kind") == "chain":
                out.append(HeaderChain(_b64(h.get("data"), f"headers[{i}].data"), int(h.get("start", 0)), network, name=name,
                                       min_work_bits=min_work))
            elif h.get("kind") == "sparse":
                out.append(HeaderSet.parse(h.get("text", ""), network, name=name, min_work_bits=min_work))
            else:
                raise RequestError(f"headers[{i}].kind must be 'chain' or 'sparse'")
        except HeaderError as exc:
            raise RequestError(f"headers[{i}]: {exc}") from exc
    return out


def _certs(values: Any, what: str) -> list:
    out = []
    for i, pem in enumerate(values or []):
        if not isinstance(pem, str):
            raise RequestError(f"{what}[{i}] must be PEM text")
        try:
            out += pki.load_certificates(pem.encode("ascii"))
        except ValueError as exc:
            raise RequestError(f"{what}[{i}] is not a PEM certificate") from exc
    return out


def _crls(values: Any) -> list:
    out = []
    for i, pem in enumerate(values or []):
        if not isinstance(pem, str):
            raise RequestError(f"crls[{i}] must be PEM text")
        try:
            out += pki.load_crls(pem.encode("ascii"))
        except ValueError as exc:
            raise RequestError(f"crls[{i}] is not a PEM CRL") from exc
    return out


def _subject(req: dict) -> tuple[bytes | None, bytes | None]:
    file_bytes = _b64(req["file"], "file") if "file" in req else None
    digest = _hex(req["digest"], "digest") if "digest" in req else None
    if file_bytes is not None and digest is not None:
        raise RequestError("give file or digest, not both")
    return file_bytes, digest


def _run(req: dict):
    if not isinstance(req, dict):
        raise RequestError("the request must be a JSON object")
    if req.get("api", API) != API:
        raise RequestError(f"api {req.get('api')!r}; this verifier answers {API}")
    if req.get("network", "mainnet") not in NETWORKS:
        raise RequestError(f"network must be one of {', '.join(sorted(NETWORKS))}")
    if "explorer" in req:
        raise RequestError("this entry point makes no network call: fetch headers yourself and pass them as sparse headers, naming where they came from")
    kind = req.get("kind")
    label = req.get("label")
    if kind == "ots":
        file_bytes, digest = _subject(req)
        return ots.verify(_b64(req.get("proof"), "proof"), _sources(req), file_bytes=file_bytes, digest=digest,
                          network=NETWORKS[req.get("network", "mainnet")], subject=label)
    if kind == "rfc3161":
        file_bytes, digest = _subject(req)
        return rfc3161.verify(_b64(req.get("token"), "token"), file_bytes=file_bytes, digest=digest,
                              digest_alg=req.get("digest_alg", "sha256"), roots=_certs(req.get("roots"), "roots"),
                              extra_certs=_certs(req.get("chain"), "chain"), subject=label, crls=_crls(req.get("crls")))
    if kind == "merkle":
        proof = req.get("proof")
        if not isinstance(proof, dict):
            raise RequestError("proof must be an object")
        leaf = _b64(req["leaf"], "leaf") if "leaf" in req else _hex(proof.get("leaf", ""), "proof.leaf")
        root = _hex(req["root"], "root", 32) if "root" in req else None
        size = req.get("tree_size")
        if size is not None and (not isinstance(size, int) or isinstance(size, bool)):
            raise RequestError("tree_size must be a whole number")
        return merkle.verify_inclusion(leaf, proof, expected_root=root, subject=label, expected_size=size)
    if kind == "anchors":
        batch_doc = req.get("batch")
        anchor_files = {name: _b64(v, f"anchor_files.{name}") for name, v in (req.get("anchor_files") or {}).items()}
        held = {path: _b64(v, f"files.{path}") for path, v in (req.get("files") or {}).items()}
        try:
            batch = anchors.batch_from_doc(batch_doc, anchor_files, name=label or "batch")
        except anchors.BatchError as exc:
            return make_verdict("anchor-batch", f"anchor batch {label or 'batch'}",
                                [Check("anchors.batch", Status.FAIL, "the batch could not be read", reasons=[str(exc)])],
                                {o: "The anchor batch could not be read." for o in Outcome}, ANCHOR_LIMITS)
        return anchors.verify_batch(batch, header_sources=_sources(req), network=NETWORKS[req.get("network", "mainnet")],
                                    roots=_certs(req.get("roots"), "roots"), extra_certs=_certs(req.get("chain"), "chain"),
                                    held=held, crls=_crls(req.get("crls")))
    if kind == "ledger-anchor":
        from . import ledger_anchors

        files = req.get("files")
        if not isinstance(files, dict):
            raise RequestError("files must map manifest.json, root.preimage and its proof files to base64")
        decoded = {}
        for name, value in files.items():
            if name != "manifest.json" and not name.startswith("root.preimage"):
                raise RequestError(f"files.{name}: an anchor directory holds manifest.json and root.preimage files only")
            decoded[name] = _b64(value, f"files.{name}")
        return ledger_anchors.verify_files(decoded, name=label or "", header_sources=_sources(req),
                                           network=NETWORKS[req.get("network", "mainnet")], roots=_certs(req.get("roots"), "roots"),
                                           extra_certs=_certs(req.get("chain"), "chain"), crls=_crls(req.get("crls")))
    if kind == "ledger-anchor-set":
        from . import ledger_anchors

        files = req.get("files")
        if not isinstance(files, dict):
            raise RequestError("files must map each path under the anchors directory (index.jsonl, "
                               "YYYY/MM/DD/HHMMSSZ/manifest.json, ...) to base64")
        decoded = {path: _b64(value, f"files.{path}") for path, value in files.items()}
        for path in decoded:
            parts = PurePosixPath(path).parts
            if not parts or PurePosixPath(path).is_absolute() or ".." in parts:
                raise RequestError(f"files.{path}: not a relative path inside the anchors directory")
        return ledger_anchors.verify_set_files(decoded, name=label or "", header_sources=_sources(req),
                                               network=NETWORKS[req.get("network", "mainnet")], roots=_certs(req.get("roots"), "roots"),
                                               extra_certs=_certs(req.get("chain"), "chain"), crls=_crls(req.get("crls")))
    if kind == "record-certificate":
        from . import record_certificate

        events = req.get("events")
        if events is not None and not isinstance(events, list):
            raise RequestError("events must be a list of ledger-event events")
        return record_certificate.verify(_b64(req.get("certificate_file"), "certificate_file"),
                                         _b64(req["signature"], "signature") if "signature" in req else None,
                                         header_sources=_sources(req), network=NETWORKS[req.get("network", "mainnet")],
                                         roots=_certs(req.get("roots"), "roots"), extra_certs=_certs(req.get("chain"), "chain"),
                                         crls=_crls(req.get("crls")), events=events, subject=label,
                                         index=_index(req["index"]) if "index" in req else None)
    if kind == "certificate":
        cert = req.get("certificate")
        if ("certificate_file" in req) == ("certificate" in req):
            raise RequestError("give the certificate as certificate (its JSON object) or as certificate_file "
                               "(base64 of the file received, JSON or PDF), one of the two")
        if "certificate_file" in req:
            raw = _b64(req["certificate_file"], "certificate_file")  # a PDF is read by this verifier's own reader
        elif isinstance(cert, dict):
            raw = json.dumps(cert).encode("utf-8")
        else:
            raise RequestError("certificate must be the certificate's JSON object")
        file_bytes = _b64(req["file"], "file") if "file" in req else None
        events = req.get("events")
        if events is not None and not isinstance(events, list):
            raise RequestError("events must be a list of ledger-event/v0 events")
        return certificate.verify(raw, exported_file=file_bytes, header_sources=_sources(req),
                                  network=NETWORKS[req.get("network", "mainnet")], roots=_certs(req.get("roots"), "roots"),
                                  extra_certs=_certs(req.get("chain"), "chain"), crls=_crls(req.get("crls")), subject=label,
                                  events=events,
                                  authorship_file=_b64(req["authorship_file"], "authorship_file") if "authorship_file" in req else None)
    if kind == "chain":
        events = req.get("events")
        if not isinstance(events, list):
            raise RequestError("events must be a list of ledger-event/v0 events")
        if "disclosure" in req:
            from . import ledger_text

            if not isinstance(req["disclosure"], dict):
                raise RequestError("disclosure must be an object with doc_key_hex and steps")
            return ledger_text.verify(events, req["disclosure"], subject=label)
        return ledger_events.verify(events, subject=label)
    if kind == "ledger-acceptance":
        from . import ledger_acceptance

        key = None
        if isinstance(req.get("key"), str) and req["key"].startswith("did:key:"):
            from .base58 import EncodingError, did_key_ed25519

            try:
                key = did_key_ed25519(req["key"])
            except EncodingError as exc:
                raise RequestError(f"key: {exc}") from exc
        elif "key" in req:
            key = _hex(req["key"], "key", 32)
        for name in ("root_record", "hour"):
            if name in req and not isinstance(req[name], dict):
                raise RequestError(f"{name} must be a JSON object")
        return ledger_acceptance.verify(req.get("proof"), public_key=key, root_record=req.get("root_record"), hour=req.get("hour"),
                                        header_sources=_sources(req), network=NETWORKS[req.get("network", "mainnet")],
                                        roots=_certs(req.get("roots"), "roots"), extra_certs=_certs(req.get("chain"), "chain"),
                                        crls=_crls(req.get("crls")), subject=label)
    raise RequestError("kind must be one of ots, rfc3161, merkle, anchors, ledger-anchor, ledger-anchor-set, certificate, "
                       "record-certificate, chain, ledger-acceptance")


def _index(value: Any) -> list:
    """The public submission index as GET /api/submission-index answers it, or a list of its entries."""
    from . import record_certificate

    if isinstance(value, dict) and value.get("contract") in record_certificate.INDEX_CONTRACTS \
            and isinstance(value.get("entries"), list):
        return value["entries"]
    if isinstance(value, list):
        return value
    raise RequestError("index must be the submission index (submission-index/v0, v0.1 or v0.2) or a list of its entries")


def _certificate_json(value: Any) -> dict | None:
    """The certificate's JSON object from a certificate_file, for the report
    page; None where it cannot be read (the verdict says why)."""
    from . import pdf

    try:
        raw = _b64(value, "certificate_file")
        cert = json.loads((pdf.extract(raw) if raw.startswith(b"%PDF-") else raw).decode("utf-8"))
    except (RequestError, pdf.PdfError, UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return None
    return cert if isinstance(cert, dict) else None


def verify(request: dict) -> dict:
    """Answer one request. Never raises for a malformed request: the answer
    then carries ``error``."""
    try:
        verdict = _run(request)
        answer = verdict.to_dict()
        if isinstance(request, dict) and request.get("render") == "html":
            from . import report

            cert = request.get("certificate") if request.get("kind") == "certificate" else None
            if request.get("kind") == "certificate" and "certificate_file" in request:
                cert = _certificate_json(request["certificate_file"])
            answer["html"] = report.render(verdict, cert if isinstance(cert, dict) else None,
                                           "Provenance Ledger certificate: verification report" if cert else None)
        return answer
    except (RequestError, KeyError, TypeError, AttributeError) as exc:
        return {"api": API, "error": str(exc) if isinstance(exc, RequestError) else f"malformed request: {exc!r}",
                "tool": {"name": "fm-verify", "version": __version__}}
    except Exception as exc:  # a fault in the verifier: an error, never an outcome
        return {"api": API, "error": f"internal error ({type(exc).__name__}): a fault in the verifier, not a verdict",
                "internal": True, "tool": {"name": "fm-verify", "version": __version__}}


def bitcoin_heights(proofs: Any) -> dict:
    """The Bitcoin block heights a list of OpenTimestamps proofs (base64) name, so a page can fetch those headers
    and nothing else: ``{"heights": [...]}``, or ``{"error": ...}`` naming the proof that could not be read."""
    if not isinstance(proofs, list):
        return {"api": API, "error": "proofs must be a list of base64 OpenTimestamps proofs"}
    found: set[int] = set()
    for i, value in enumerate(proofs):
        try:
            proof = ots.parse(_b64(value, f"proofs[{i}]"))
            found.update(leaf.attestation.height for leaf in ots.leaves(proof.timestamp) if leaf.attestation.kind == "bitcoin")
        except (RequestError, ots.OtsError) as exc:
            return {"api": API, "error": f"proofs[{i}]: {exc}"}
    return {"api": API, "heights": sorted(found)}


def verify_json(text: str) -> str:
    """The same, JSON text in and out."""
    try:
        request = json.loads(text)
    except json.JSONDecodeError as exc:
        return json.dumps({"api": API, "error": f"the request is not JSON: {exc}"})
    except RecursionError:
        return json.dumps({"api": API, "error": "the request is nested too deeply to read"})
    return json.dumps(verify(request), ensure_ascii=False)
