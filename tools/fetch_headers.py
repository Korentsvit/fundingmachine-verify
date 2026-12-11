"""Fetch the Bitcoin block headers a set of OpenTimestamps proofs names, from
two explorers, and keep them only if the explorers agree.

    python tools/fetch_headers.py DIR OUT [--explorer URL --explorer URL ...] [--known HEADERS]
    python tools/fetch_headers.py CERTIFICATE OUT [...]

Reads every ``*.ots`` file under DIR, or the OpenTimestamps proof inside a
Provenance Ledger certificate (``ledger-certificate/v0`` or
``record-certificate/v0``, its JSON or its PDF form), collects the heights of their Bitcoin attestations, and asks each explorer (default https://mempool.space/api and
https://blockstream.info/api, both Esplora) for its list of blocks from each
height down (``/blocks/HEIGHT``, ten blocks an answer, so heights close
together share a request). Each header is rebuilt from its block's fields and
must hash to the block's id; it is kept only if every explorer gives the same
bytes. OUT receives the headers as
``HEIGHT HEX`` lines, the sparse form ``fm-verify --headers`` reads, under
comments naming the explorers, the time and each block's hash. Any
disagreement stops it with exit 1 and nothing is written.

With ``--known HEADERS`` (a headers file this tool wrote earlier, such as a
filed verdict's ``headers.txt``), a height that file holds is taken from it and
not asked for again; only the others are fetched. A block's header does not
change once it is deep in the chain, fm-verify checks each header's proof of
work whichever way it came, and OUT's comments say how many came from the file.

The verdict still relies on the explorers: two that agree are harder to
mislead than one, and a node of your own (``--bitcoind``) is stronger still.
"""

from __future__ import annotations

import base64
import binascii
import concurrent.futures
import datetime as _dt
import hashlib
import json
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from fmverify import ots  # noqa: E402

EXPLORERS = ("https://mempool.space/api", "https://blockstream.info/api")


class HeaderFetchError(Exception):
    pass


class Stopped(HeaderFetchError):
    """An explorer left off because another one failed first; that failure is the one reported."""


RETRY_AFTER_MAX = 60.0
# Seconds for each connection attempt and each read. An explorer's name can stand for several addresses, tried in
# turn, and one that drops a runner's connections costs this much per address before the next is tried; the answers
# here are a few kilobytes and come in well under a second.
TIMEOUT = 8.0


def get(url: str, tries: int = 5, wait: float = 2.0, sleep=time.sleep) -> str:
    """The text at url. A rate limit (429), a server error (5xx), a timeout (408 or local) or a broken connection
    is tried again, up to `tries` times in all, waiting `wait` and twice as long each time after (2, 4, 8 and 16
    seconds by default), or as long as a 429 or 503 asks in its Retry-After seconds, at most a minute; any other
    answer stops at once. Each retry is told on stderr, so a slow run shows why it is slow."""
    for attempt in range(1, tries + 1):
        try:
            with urllib.request.urlopen(url, timeout=TIMEOUT) as r:
                return r.read().decode("ascii").strip()
        except urllib.error.HTTPError as e:
            if not (e.code in (408, 429) or e.code >= 500) or attempt == tries:
                raise
            delay, why = retry_after(e) if e.code in (429, 503) else None, f"HTTP {e.code}"
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            if attempt == tries:
                raise
            delay, why = None, type(e).__name__
        delay = delay if delay is not None else wait * 2 ** (attempt - 1)
        print(f"{url}: {why}; try {attempt + 1} of {tries} in {delay:g} s", file=sys.stderr, flush=True)
        sleep(delay)
    raise AssertionError("unreachable")


def retry_after(e: urllib.error.HTTPError) -> float | None:
    """The seconds a Retry-After header asks for, at most RETRY_AFTER_MAX; None when it is absent or not a number."""
    value = e.headers.get("Retry-After") if e.headers is not None else None
    try:
        seconds = float(value.strip())
    except (AttributeError, ValueError):
        return None
    return min(max(seconds, 0.0), RETRY_AFTER_MAX)


def heights(directory: Path) -> list[int]:
    if directory.is_file():
        return certificate_heights(directory.read_bytes())
    found = set()
    for path in sorted(directory.rglob("*.ots")):
        proof = ots.parse(path.read_bytes())
        found.update(leaf.attestation.height for leaf in ots.leaves(proof.timestamp) if leaf.attestation.kind == "bitcoin")
    return sorted(found)


def certificate_heights(raw: bytes) -> list[int]:
    """The heights a certificate's anchor proof names (``ledger_root.anchor.opentimestamps.proof_b64``); none while
    the certificate has no root, no anchor, or a proof still pending."""
    from fmverify import pdf

    cert = json.loads((pdf.extract(raw) if raw.startswith(b"%PDF-") else raw).decode("utf-8"))
    if cert.get("contract") == "record-certificate/v0":  # docs/RECORD_CERTIFICATE.md: the whole proof, inline
        proof_b64 = (cert.get("anchor") or {}).get("opentimestamps_b64")
    else:
        proof_b64 = ((((cert.get("credentialSubject") or {}).get("ledger_root") or {}).get("anchor") or {})
                     .get("opentimestamps") or {}).get("proof_b64")
    if not proof_b64:
        return []
    proof = ots.parse(base64.b64decode(proof_b64, validate=True))
    return sorted({leaf.attestation.height for leaf in ots.leaves(proof.timestamp) if leaf.attestation.kind == "bitcoin"})


def block_hash(header: bytes) -> str:
    return hashlib.sha256(hashlib.sha256(header).digest()).digest()[::-1].hex()


def fetch_headers(wanted: list[int], explorers: tuple[str, ...] = EXPLORERS) -> dict[int, tuple[str, bytes]]:
    """Every explorer's block hash and header at each wanted height, kept only where all of them agree. The
    explorers are asked at the same time, each in its own thread and one request at a time as before, so the run
    takes as long as the slower explorer rather than both together, and no explorer is asked faster than before.
    The first failure stops the other explorers at their next height."""
    stop = threading.Event()

    def one(base: str) -> list[tuple[str, bytes]]:
        try:
            return explorer_headers(base, wanted, stop)
        except Exception:
            stop.set()
            raise

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(explorers)) as pool:
        futures = [pool.submit(one, base) for base in explorers]
        concurrent.futures.wait(futures, return_when=concurrent.futures.FIRST_EXCEPTION)
        failed = [f.exception() for f in futures if f.done() and f.exception() is not None]
        if failed:  # a failure is raised before any agreement is looked at, the first one rather than a Stopped
            raise next((e for e in failed if not isinstance(e, Stopped)), failed[0])
        per_explorer = [f.result() for f in futures]
    out: dict[int, tuple[str, bytes]] = {}
    for i, h in enumerate(wanted):
        answers = [got[i] for got in per_explorer]
        if len(set(answers)) != 1:
            raise HeaderFetchError(f"the explorers disagree on height {h}: " + ", ".join(f"{e} {a[0]}" for e, a in zip(explorers, answers)))
        out[h] = answers[0]
    return out


def explorer_headers(base: str, wanted: list[int], stop: threading.Event | None = None) -> list[tuple[str, bytes]]:
    """One explorer's (block hash, header) at each wanted height, in order. It is asked for its blocks from the
    highest height not yet given down (``/blocks/HEIGHT``: that block and the nine below it on Esplora), so one
    answer covers every wanted height among them. Each block's header is rebuilt from its fields and must hash to
    the block's id, and the block asked for must be among them. Progress is told on stderr every 25 requests."""
    given: dict[int, tuple[str, bytes]] = {}
    asked, started = 0, time.monotonic()
    for h in sorted(set(wanted), reverse=True):
        if h in given:
            continue
        if stop is not None and stop.is_set():
            raise Stopped(f"{base}: stopped at height {h}, another explorer failed")
        answer = get(f"{base.rstrip('/')}/blocks/{h}")
        asked += 1
        try:
            blocks = [(int(b["height"]), str(b["id"]), header_from_fields(b)) for b in json.loads(answer)]
        except (KeyError, TypeError, ValueError, struct.error) as exc:
            raise HeaderFetchError(f"{base} answered height {h} with something other than a list of blocks ({exc})") from None
        for height, bh, raw in blocks:
            if block_hash(raw) != bh:
                raise HeaderFetchError(f"{base} gave height {height} the block {bh}, but a header that does not hash to it")
            if given.get(height, (bh, raw)) != (bh, raw):
                raise HeaderFetchError(f"{base} gave height {height} two different blocks")
            given[height] = (bh, raw)
        if h not in given:
            raise HeaderFetchError(f"{base} gave no block at height {h}")
        if asked % 25 == 0:
            done = sum(x in given for x in set(wanted))
            print(f"{base}: {done} of {len(set(wanted))} heights in {asked} requests, {time.monotonic() - started:.0f} s",
                  file=sys.stderr, flush=True)
    return [given[h] for h in wanted]


def header_from_fields(block: dict) -> bytes:
    """The 80-byte header an Esplora block describes: its version, previous block, Merkle root, time, bits and
    nonce, in the order and byte order Bitcoin hashes them."""
    prev = block["previousblockhash"] or "00" * 32  # none for the first block
    raw = (struct.pack("<I", int(block["version"]) & 0xFFFFFFFF) + bytes.fromhex(prev)[::-1]
           + bytes.fromhex(block["merkle_root"])[::-1]
           + struct.pack("<III", int(block["timestamp"]), int(block["bits"]), int(block["nonce"])))
    if len(raw) != 80:
        raise ValueError(f"a header of {len(raw)} bytes")
    return raw


def known_headers(path: Path) -> dict[int, tuple[str, bytes]]:
    """The headers in a file this tool wrote earlier, by height, each with the hash of its block."""
    from fmverify.bitcoin import HeaderSet

    found = HeaderSet.parse(path.read_text(encoding="utf-8"), name=str(path))
    return {h: (block_hash(header.raw), header.raw) for h, header in found.headers.items()}


def gather(wanted: list[int], explorers: tuple[str, ...] = EXPLORERS,
           known: dict[int, tuple[str, bytes]] | None = None) -> tuple[dict[int, tuple[str, bytes]], int]:
    """The header at each wanted height: from `known` where it holds one, else from the explorers, who must agree;
    with how many came from `known`. With every height known, no explorer is asked."""
    known = known or {}
    out = {h: known[h] for h in wanted if h in known}
    reused = len(out)
    missing = [h for h in wanted if h not in known]
    if missing:
        out.update(fetch_headers(missing, explorers))
    return out, reused


def render(headers: dict[int, tuple[str, bytes]], explorers: tuple[str, ...], at: str,
           known: str | None = None, reused: int = 0) -> str:
    if reused:
        lines = [f"# Bitcoin block headers: {reused} of these {len(headers)} taken from {known}, written earlier by",
                 "# this tool when two explorers had agreed on them; the others, if any, fetched",
                 f"# {at} from {' and '.join(explorers)}, where every explorer gave the same header.",
                 "# Each hashes to the block hash given.",
                 "# The verdict relies on these explorers for which block is at each height."]
    else:
        lines = [f"# Bitcoin block headers fetched {at} from {' and '.join(explorers)};",
                 "# every explorer gave the same header, and each hashes to the block hash given.",
                 "# The verdict relies on these explorers for which block is at each height."]
    for h, (bh, raw) in sorted(headers.items()):
        lines += [f"# {h}: block {bh}", f"{h} {raw.hex()}"]
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    options = ("--explorer", "--known")
    explorers = tuple(argv[i + 1] for i, a in enumerate(argv) if a == "--explorer" and i + 1 < len(argv))
    knowns = [argv[i + 1] for i, a in enumerate(argv) if a == "--known" and i + 1 < len(argv)]
    rest = [a for i, a in enumerate(argv) if a not in options and (i == 0 or argv[i - 1] not in options)]
    explorers = explorers or EXPLORERS
    if len(rest) != 2 or len(set(explorers)) < 2 or len(knowns) > 1:
        print(__doc__, file=sys.stderr)
        return 64
    directory, out = Path(rest[0]), Path(rest[1])
    known = knowns[0] if knowns else None
    try:
        wanted = heights(directory)
        if not wanted:
            print(f"no Bitcoin attestation in any proof under {directory}: nothing to fetch", file=sys.stderr)
            return 1
        headers, reused = gather(wanted, explorers, known_headers(Path(known)) if known else None)
    except (HeaderFetchError, ots.OtsError, urllib.error.URLError, TimeoutError, ConnectionError, ValueError,
            binascii.Error, AttributeError, OSError) as exc:
        print(f"not written: {exc}", file=sys.stderr)
        return 1
    at = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    out.write_text(render(headers, explorers, at, known, reused), encoding="utf-8")
    fetched = len(headers) - reused
    how = f"{reused} from {known}, {fetched} fetched" if reused else f"{fetched} fetched"
    print(f"{len(headers)} headers ({', '.join(map(str, wanted))}) written to {out}; {how}"
          + (f"; {len(explorers)} explorers agree" if fetched else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
