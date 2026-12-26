"""Build the fixtures from committed inputs, offline.

    python tools/make_fixtures.py

Inputs: fixtures/bitcoin/mainnet/headers-sparse.txt and coinbase-840000.json
(captured by tools/fetch_mainnet.py). Outputs: contiguous header files, a
regtest header chain, a test PKI (tools/tsa_fixtures.py), and one directory
per case under fixtures/ots/ and fixtures/rfc3161/, each
with an ``expected.json`` naming the outcome the verifier must reach. The
build is deterministic: running it twice gives the same bytes.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from fmverify import ots  # noqa: E402

sys.path.insert(0, str(ROOT / "tools"))
import chain_fixtures  # noqa: E402
import pdf_fixtures  # noqa: E402
import tsa_fixtures  # noqa: E402
from fmverify.bitcoin import parse_header  # noqa: E402

FIX = ROOT / "fixtures"
MAIN = FIX / "bitcoin" / "mainnet"
REG = FIX / "bitcoin" / "regtest"
CASES = FIX / "ots"

SHA256 = ots.Op(0x08)


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha256d(b: bytes) -> bytes:
    return sha256(sha256(b))


def append(arg: bytes) -> ots.Op:
    return ots.Op(0xF0, arg)


def prepend(arg: bytes) -> ots.Op:
    return ots.Op(0xF1, arg)


def bitcoin_attestation(height: int) -> ots.Attestation:
    return ots.Attestation(ots.TAG_BITCOIN, ots._varuint(height))


def pending_attestation(uri: str) -> ots.Attestation:
    return ots.Attestation(ots.TAG_PENDING, ots._varbytes(uri.encode("ascii")))


def chain(msg: bytes, ops: list[ots.Op], end) -> ots.Timestamp:
    """A single path of operations from ``msg`` ending in ``end`` (an
    attestation or a ready Timestamp's entries)."""
    if not ops:
        ts = ots.Timestamp(msg)
        ts.entries = end if isinstance(end, list) else [end]
        return ts
    op = ops[0]
    return ots.Timestamp(msg, [(op, chain(op.apply(msg), ops[1:], end))])


def run(msg: bytes, ops: list[ots.Op]) -> bytes:
    for op in ops:
        msg = op.apply(msg)
    return msg


def merkle_ops(branch_internal: list[bytes], pos: int) -> list[ots.Op]:
    out: list[ots.Op] = []
    for sibling in branch_internal:
        out += [append(sibling) if pos % 2 == 0 else prepend(sibling), SHA256, SHA256]
        pos //= 2
    return out


def read_sparse(path: Path) -> dict[int, bytes]:
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            h, hexs = line.split()
            out[int(h)] = bytes.fromhex(hexs)
    return out


def write_case(name: str, proof: bytes, expected: dict, files: dict[str, bytes]) -> None:
    d = CASES / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "proof.ots").write_bytes(proof)
    for fname, data in files.items():
        (d / fname).write_bytes(data)
    (d / "expected.json").write_text(json.dumps(expected, indent=1) + "\n", encoding="utf-8")


def mine_regtest(prev: bytes, merkle_root: bytes, time: int) -> bytes:
    bits = 0x207FFFFF
    target = 0x7FFFFF << (8 * (0x20 - 3))
    for nonce in range(1 << 32):
        h = struct.pack("<i", 4) + prev + merkle_root + struct.pack("<III", time, bits, nonce)
        if int.from_bytes(sha256d(h), "little") <= target:
            return h
    raise RuntimeError("no nonce")


SAMPLE_REPO = {
    "docs/RULINGS-example.md": b"# Example rulings\n\nA synthetic document for the verifier's fixtures. It is not a FundingMachine ruling.\n",
    "docs/decisions.d/2026-10-16-example.md": b"| 2026-10-16 | example | A synthetic decision row | Fixture only | none |\n",
    "manifests/example-release.json": b'{"release": "example", "files": 3}\n',
    "data/example.csv": b"id,value\n1,10\n2,20\n",
}


def build_anchors() -> None:
    """Anchor batches over a synthetic repository: a regtest OpenTimestamps
    proof and a test-authority RFC 3161 token over each batch root."""
    out = FIX / "anchors"
    if out.exists():
        shutil.rmtree(out)
    for rel, data in SAMPLE_REPO.items():
        (out / "repo" / rel).parent.mkdir(parents=True, exist_ok=True)
        (out / "repo" / rel).write_bytes(data)
    changed = dict(SAMPLE_REPO)
    changed["docs/RULINGS-example.md"] = SAMPLE_REPO["docs/RULINGS-example.md"].replace(b"synthetic", b"edited")
    del changed["data/example.csv"]
    for rel, data in changed.items():
        (out / "repo-changed" / rel).parent.mkdir(parents=True, exist_ok=True)
        (out / "repo-changed" / rel).write_bytes(data)

    from fmverify import merkle

    entries = [{"path": rel, "sha256": sha256(SAMPLE_REPO[rel]).hex()} for rel in sorted(SAMPLE_REPO)]

    def leaves(items):
        return [f"{e['sha256']} {e['path']}".encode() for e in items]

    root = merkle.tree_hash(leaves(entries))
    other_root = sha256(b"some other batch root")

    # A regtest chain whose block 4 commits to the root through calendar- and transaction-shaped operations.
    path_ops = [append(sha256(b"anchor nonce")[:16]), SHA256, prepend(sha256(b"anchor calendar sibling")), SHA256,
                prepend(bytes.fromhex("0100000001") + bytes(36) + bytes.fromhex("00ffffffff01") + bytes(8) + bytes.fromhex("226a20")),
                append(bytes(4)), SHA256, SHA256] + merkle_ops([sha256d(b"anchor block sibling")], 1)
    commitment = run(root, path_ops)
    prev, headers = bytes(32), []
    for height in range(7):
        h = mine_regtest(prev, commitment if height == 4 else sha256d(b"anchor regtest %d" % height), 1760100000 + 600 * height)
        headers.append(h)
        prev = sha256d(h)
    (REG / "anchors-headers-0-6.bin").write_bytes(b"".join(headers))

    def ots_over(digest: bytes, ops, end) -> bytes:
        return ots.DetachedTimestamp(SHA256, chain(digest, ops, end)).serialize()

    good_ots = ots_over(root, path_ops, bitcoin_attestation(4))
    pending_ots = ots_over(root, path_ops[:2], pending_attestation("https://calendar.example.org"))
    other_ots = ots_over(other_root, path_ops[:2], pending_attestation("https://calendar.example.org"))

    tsa_k, tsa_cert, ica = tsa_fixtures.test_authority()

    def tsr(value: bytes, **kw) -> bytes:
        return tsa_fixtures.token(tsa_k, tsa_cert, [tsa_cert, ica], b"", serial=2001, sig="rsa", imprint_value=value, **kw)

    good_tsr = tsr(root)
    import datetime as _dt

    backdated_tsr = tsr(root, tamper_gen_time=_dt.datetime(2026, 9, 1, tzinfo=_dt.timezone.utc))
    common = {"network": "regtest", "headers_chain": [{"path": "../../bitcoin/regtest/anchors-headers-0-6.bin", "start": 0}],
              "roots": ["../../rfc3161/pki/root.pem"]}

    def batch(name, items, batch_root, ots_bytes, tsr_bytes, expected):
        d = out / name
        d.mkdir(parents=True, exist_ok=True)
        doc = {"format": "fm-anchor-batch/0", "tree": "rfc9162-sha256", "leaf_encoding": "sha256-path-v0",
               "leaves": items, "root": batch_root.hex(), "ots": ["root.ots"], "rfc3161": ["root.test-tsa.tsr"]}
        (d / "batch.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        (d / "root.ots").write_bytes(ots_bytes)
        (d / "root.test-tsa.tsr").write_bytes(tsr_bytes)
        (d / "expected.json").write_text(json.dumps({**common, **expected}, indent=1) + "\n", encoding="utf-8")

    batch("batch-valid", entries, root, good_ots, good_tsr,
          {"description": "Four files, an anchored root, a confirmed OpenTimestamps proof and a test-authority token",
           "repo_root": "../repo", "outcome": "valid"})
    batch("checkout-changed", entries, root, good_ots, good_tsr,
          {"description": "The same batch against a checkout where one file was edited and one removed: the anchors still hold for what was listed",
           "repo_root": "../repo-changed", "outcome": "valid", "warning": ["anchors.checkout"]})
    batch("named-file-changed", entries, root, good_ots, good_tsr,
          {"description": "A reader holds the edited file and asks whether it is the anchored one",
           "repo_root": "../repo-changed", "files": ["docs/RULINGS-example.md"], "outcome": "invalid", "failing": ["anchors.file"]})
    swapped = [entries[1], entries[0]] + entries[2:]
    batch("batch-reordered", swapped, root, good_ots, good_tsr,
          {"description": "Two listed files swapped after the root was made", "outcome": "invalid", "failing": ["anchors.root"]})
    batch("batch-file-removed", entries[:-1], root, good_ots, good_tsr,
          {"description": "One listed file dropped after the root was made", "outcome": "invalid", "failing": ["anchors.root"]})
    batch("ots-pending", entries, root, pending_ots, good_tsr,
          {"description": "The OpenTimestamps proof is still pending; the token holds", "outcome": "valid", "warning": ["anchors.policy"]})
    batch("tsa-back-dated", entries, root, good_ots, backdated_tsr,
          {"description": "The token's time moved a month earlier after signing", "outcome": "invalid",
           "failing": ["anchors.rfc3161.root.test-tsa.tsr"]})
    batch("ots-other-root", entries, root, other_ots, good_tsr,
          {"description": "The OpenTimestamps proof covers a different root", "outcome": "invalid",
           "failing": ["anchors.ots.root.ots"]})


LEDGER_REPO = {
    "docs/STANDING_RULINGS.md": b"# Standing rulings (synthetic)\n\nA made-up rulings file for the verifier's fixtures; it is no FundingMachine ruling.\n",
    "docs/DECISIONS_LOG.md": (b"# Decisions log (synthetic)\n\n| Date | Layer | Ruling | Why | Pull request |\n| --- | --- | --- | --- | --- |\n"
                              b"| 2026-10-15 | example | A made-up first row | Fixture only | #1 |\n"
                              b"| 2026-10-16 | example | A made-up second row | Fixture only | #2 |\n"),
    "docs/decisions.d/2026-10-16-example.md": b"| 2026-10-16 | example | A made-up fragment row | Fixture only | this pull request |\n",
}


def build_ledger_anchors() -> None:
    """Anchors in the Provenance Ledger's layout (docs/ANCHORING.md v0) over a
    synthetic repository: descriptor leaves, root.preimage, a regtest
    OpenTimestamps proof and two test authorities' tokens."""
    import datetime as _dt

    from fmverify import ledger_anchors

    out = FIX / "ledger-anchors"
    if out.exists():
        shutil.rmtree(out)
    repo = "example/repository"
    for rel, data in LEDGER_REPO.items():
        (out / "repo" / rel).parent.mkdir(parents=True, exist_ok=True)
        (out / "repo" / rel).write_bytes(data)
    changed = dict(LEDGER_REPO)
    changed["docs/STANDING_RULINGS.md"] = LEDGER_REPO["docs/STANDING_RULINGS.md"] + b"\nA ruling added later.\n"
    for rel, data in changed.items():
        (out / "repo-later" / rel).parent.mkdir(parents=True, exist_ok=True)
        (out / "repo-later" / rel).write_bytes(data)
    # The day after: the fragment assembled into the log, as fundingmachine-core's
    # atlas/decisions.py does it (rows appended, the pull request number written in).
    assembled = {k: v for k, v in LEDGER_REPO.items() if "decisions.d" not in k}
    assembled["docs/DECISIONS_LOG.md"] += LEDGER_REPO["docs/decisions.d/2026-10-16-example.md"].replace(b"this pull request", b"#3")
    for rel, data in assembled.items():
        (out / "repo-assembled" / rel).parent.mkdir(parents=True, exist_ok=True)
        (out / "repo-assembled" / rel).write_bytes(data)

    def desc(kind: str, path: str, digest: bytes) -> dict:
        return {"kind": kind, "path": path, "ref": "main", "repo": repo, "sha256": digest.hex()}

    entries = [line for line in LEDGER_REPO["docs/DECISIONS_LOG.md"].decode().splitlines() if line.startswith("| 2026")]
    descriptors = [desc("standing_rulings", "docs/STANDING_RULINGS.md", sha256(LEDGER_REPO["docs/STANDING_RULINGS.md"])),
                   desc("decisions_log", "docs/DECISIONS_LOG.md", sha256(LEDGER_REPO["docs/DECISIONS_LOG.md"])),
                   desc("decisions_fragment", "docs/decisions.d/2026-10-16-example.md", sha256(LEDGER_REPO["docs/decisions.d/2026-10-16-example.md"]))]
    descriptors += [desc("decisions_entry", "docs/DECISIONS_LOG.md", sha256(e.encode())) for e in entries]
    leaves = ledger_anchors.sorted_leaves(descriptors)
    preimage = ledger_anchors.preimage_for(leaves)
    root = sha256(preimage)
    from fmverify import merkle

    assert merkle.tree_hash(leaves) == root

    # Regtest block 2 commits to SHA-256(root.preimage) = root.
    path_ops = [append(sha256(b"ledger anchor nonce")[:16]), SHA256,
                prepend(bytes.fromhex("0100000001") + bytes(36) + bytes.fromhex("00ffffffff01") + bytes(8) + bytes.fromhex("226a20")),
                append(bytes(4)), SHA256, SHA256]
    prev, headers = bytes(32), []
    for height in range(5):
        h = mine_regtest(prev, run(root, path_ops) if height == 2 else sha256d(b"ledger regtest %d" % height), 1760300000 + 600 * height)
        headers.append(h)
        prev = sha256d(h)
    (REG / "ledger-anchor-headers-0-4.bin").write_bytes(b"".join(headers))
    good_ots = ots.DetachedTimestamp(SHA256, chain(root, path_ops, bitcoin_attestation(2))).serialize()

    gen = _dt.datetime(2026, 10, 17, 8, 4, 12, tzinfo=_dt.timezone.utc)
    rsa_k, rsa_cert, ica = tsa_fixtures.test_authority()
    ec_k, ec_cert, second_root = tsa_fixtures.test_authority_second()
    (out / "pki").mkdir(parents=True)
    (out / "pki" / "second-root.pem").write_bytes(tsa_fixtures.pem(second_root))
    tsr_a = tsa_fixtures.token(rsa_k, rsa_cert, [rsa_cert, ica], preimage, serial=4001, sig="rsa", gen_time=gen)
    tsr_b = tsa_fixtures.token(ec_k, ec_cert, [ec_cert], preimage, serial=4002, sig="ecdsa", gen_time=gen)

    from fmverify import rfc3161 as _rfc3161

    def token_entry(authority: str, slug: str, data: bytes) -> dict:
        # As the Ledger's src/anchor/tsa.ts states them: genTime to the millisecond,
        # the serial as the hex of the DER integer's bytes, the policy in dotted form.
        tst = _rfc3161.parse_token(data).tst
        n = tst.serial
        raw = n.to_bytes(n.bit_length() // 8 + 1, "big")
        return {"authority": authority, "url": f"http://tsa.example/{slug}", "file": f"root.preimage.{slug}.tsr",
                "gen_time": tst.gen_time.strftime("%Y-%m-%dT%H:%M:%S.") + f"{tst.gen_time.microsecond // 1000:03d}Z",
                "serial": raw.hex(), "policy": tst.policy}

    source = {"repo": repo, "read": True, "reason": None, "default_branch": "main",
              "head": hashlib.sha1(b"synthetic head").hexdigest(), "tags": [], "absent": [],
              "release_assets": {"read": True, "reason": None, "count": 0}}
    proofs = {"preimage": "root.preimage",
              "opentimestamps": {"file": "root.preimage.ots", "accepted_by": ["https://a.calendar.example", "https://b.calendar.example"],
                                 "failed": []},
              "rfc3161": [token_entry("FM Verify Test TSA RSA", "test-rsa", tsr_a), token_entry("FM Verify Second Test TSA", "test-p256", tsr_b)]}

    def manifest(descs: list[dict], order: str = "sorted", created: str = "2026-10-17T08:04:11.000Z", previous: dict | None = None,
                 sources: list | None = None, prf: dict | None = None) -> dict:
        """anchor-manifest/v0, as the Ledger's src/anchor/anchor.ts writes it."""
        ls = ledger_anchors.sorted_leaves(descs)
        if order == "reversed":
            ls = ls[::-1]
        return {"contract": "anchor-manifest/v0", "created": created, "root": merkle.tree_hash(ls).hex(), "size": len(ls),
                "leaves": [{"leaf_hash": merkle.leaf_hash(x).hex(), "descriptor": json.loads(x)} for x in ls],
                "sources": sources if sources is not None else [source], "previous": previous,
                "proofs": prf if prf is not None else proofs}

    common = {"network": "regtest", "headers_chain": [{"path": "../../bitcoin/regtest/ledger-anchor-headers-0-4.bin", "start": 0}],
              "roots": ["../../rfc3161/pki/root.pem", "../pki/second-root.pem"]}

    def case(name: str, expected: dict, man: dict | None = None, pre: bytes = preimage, ots_bytes: bytes | None = good_ots,
             tokens: dict | None = None) -> None:
        d = out / name
        d.mkdir(parents=True)
        (d / "manifest.json").write_text(json.dumps(man if man is not None else manifest(descriptors), indent=1) + "\n", encoding="utf-8")
        (d / "root.preimage").write_bytes(pre)
        if ots_bytes is not None:
            (d / "root.preimage.ots").write_bytes(ots_bytes)
        for tname, data in (tokens if tokens is not None else {"test-rsa": tsr_a, "test-p256": tsr_b}).items():
            (d / f"root.preimage.{tname}.tsr").write_bytes(data)
        (d / "expected.json").write_text(json.dumps({**common, **expected}, indent=1) + "\n", encoding="utf-8")

    case("valid", {"description": "Five leaves (three files, two log entries) from one repository, an OpenTimestamps proof and two authorities' tokens",
                   "repos": {repo: "../repo"}, "outcome": "valid"})
    case("checkout-later", {"description": "The same anchor against a checkout where the rulings file grew since: a warning",
                            "repos": {repo: "../repo-later"}, "outcome": "valid", "warning": ["ledger_anchor.checkout.example/repository"]})
    case("checkout-assembled", {"description": ("The same anchor against a checkout where the fragment was since assembled into the log: "
                                                "the log changed (a warning) and the fragment is found as the log's new row"),
                                "repos": {repo: "../repo-assembled"}, "outcome": "valid", "warning": ["ledger_anchor.checkout.example/repository"]})
    altered = [dict(x) for x in descriptors]
    altered[0]["sha256"] = sha256(b"something else").hex()
    case("descriptor-altered", {"description": "A descriptor's hash changed after anchoring", "outcome": "invalid",
                                "failing": ["ledger_anchor.leaves"]}, man=manifest(altered))
    case("descriptor-dropped", {"description": "A descriptor removed after anchoring", "outcome": "invalid",
                                "failing": ["ledger_anchor.leaves"]}, man=manifest(descriptors[:-1]))
    case("one-authority", {"description": "Only one of the two tokens the manifest names is in the directory: valid, with warnings",
                           "outcome": "valid", "warning": ["ledger_anchor.files", "ledger_anchor.policy"]}, tokens={"test-rsa": tsr_a})
    other_pre = ledger_anchors.preimage_for(ledger_anchors.sorted_leaves(descriptors[:-1]))
    case("proofs-over-another-root", {"description": "The proofs cover another root's preimage", "outcome": "invalid",
                                      "failing": ["ledger_anchor.leaves", "ledger_anchor.ots",
                                                  "ledger_anchor.rfc3161.root.preimage.test-p256.tsr",
                                                  "ledger_anchor.rfc3161.root.preimage.test-rsa.tsr"]}, pre=other_pre)
    wrong_hash = manifest(descriptors)
    wrong_hash["leaves"][1]["leaf_hash"] = sha256(b"not this leaf").hex()
    case("leaf-hash-wrong", {"description": "A leaf hash in the manifest is not the hash of its descriptor", "outcome": "invalid",
                             "failing": ["ledger_anchor.leaves"]}, man=wrong_hash)
    case("leaves-unsorted", {"description": ("The leaves listed out of the documented order: in that order they give another root "
                                             "(a failure), and the order itself is a warning"), "outcome": "invalid",
                             "failing": ["ledger_anchor.leaves"], "warning": ["ledger_anchor.order"]},
         man=manifest(descriptors, order="reversed"))
    misstated = json.loads(json.dumps(proofs))
    misstated["rfc3161"][0]["gen_time"] = "2026-10-17T07:04:12.000Z"
    case("manifest-misstates-token", {"description": "The manifest states a genTime an hour before the token's own", "outcome": "invalid",
                                      "failing": ["ledger_anchor.statements"]}, man=manifest(descriptors, prf=misstated))
    extra = manifest(descriptors)
    extra["note"] = "a field the schema does not have"
    case("schema-violation", {"description": "A manifest with a field anchor-manifest/v0 does not have", "outcome": "invalid",
                              "failing": ["ledger_anchor.manifest_schema"]}, man=extra)
    misnamed = json.loads(json.dumps(proofs))
    misnamed["rfc3161"][0]["authority"] = "DigiCert"
    case("authority-misnamed", {"description": "The manifest names DigiCert for a token another authority signed: a warning",
                                "outcome": "valid", "warning": ["ledger_anchor.authorities"]}, man=manifest(descriptors, prf=misnamed))
    p256_k, p256_cert, _ = tsa_fixtures.test_authority_p256()
    same_org = tsa_fixtures.token(p256_k, p256_cert, [p256_cert, ica], preimage, serial=4005, sig="ecdsa", gen_time=gen)
    not_independent = {**proofs, "rfc3161": [proofs["rfc3161"][0], token_entry("FM Verify Test TSA P-256", "test-p256", same_org)]}
    case("authorities-not-independent", {"description": "Both tokens from one organisation under one root: valid, with a warning",
                                         "outcome": "valid", "warning": ["ledger_anchor.independence"]},
         man=manifest(descriptors, prf=not_independent), tokens={"test-rsa": tsr_a, "test-p256": same_org})
    unread = {**source, "repo": "example/private", "read": False, "reason": "no read token", "head": None,
              "release_assets": {"read": False, "reason": "no read token", "count": 0}}
    case("source-not-read", {"description": "One of two sources could not be read: valid for what it covers, with a warning",
                             "outcome": "valid", "warning": ["ledger_anchor.sources"]}, man=manifest(descriptors, sources=[source, unread]))
    later = manifest(descriptors)
    later["contract"] = "anchor-manifest/v1"
    case("unknown-contract", {"description": "A manifest contract this verifier does not read: indeterminate", "outcome": "indeterminate"},
         man=later)
    case("unversioned", {"description": "A manifest with no contract: descriptors found by their documented shape", "outcome": "valid"},
         man={"leaves": [{"descriptor": json.loads(x)} for x in ledger_anchors.sorted_leaves(descriptors)]})

    # Sets: an anchors directory with index.jsonl and two anchors, the second linked to the first.
    second_descs = descriptors + [desc("decisions_fragment", "docs/decisions.d/2026-10-17-example.md", sha256(b"| 2026-10-17 | later |\n"))]
    second_leaves = ledger_anchors.sorted_leaves(second_descs)
    second_pre = ledger_anchors.preimage_for(second_leaves)
    second_root = sha256(second_pre)
    gen2 = gen + _dt.timedelta(hours=1)
    tsr_a2 = tsa_fixtures.token(rsa_k, rsa_cert, [rsa_cert, ica], second_pre, serial=4003, sig="rsa", gen_time=gen2)
    tsr_b2 = tsa_fixtures.token(ec_k, ec_cert, [ec_cert], second_pre, serial=4004, sig="ecdsa", gen_time=gen2)
    pending = ots.DetachedTimestamp(SHA256, ots.Timestamp(second_root, [ots.Attestation(ots.TAG_PENDING, ots._varbytes(b"https://a.calendar.example"))]))
    proofs2 = {**proofs, "rfc3161": [token_entry("FM Verify Test TSA RSA", "test-rsa", tsr_a2),
                                     token_entry("FM Verify Second Test TSA", "test-p256", tsr_b2)]}
    first_rel, second_rel = "2026/10/17/080411Z", "2026/10/17/090411Z"
    m1 = manifest(descriptors)
    m2 = manifest(second_descs, created="2026-10-17T09:04:11.000Z", previous={"path": first_rel, "root": m1["root"]}, prf=proofs2)

    def anchor_set(name: str, expected: dict, second: dict, lines: list[dict]) -> None:
        d = out / name
        for rel, man, pre, ots_b, toks in ((first_rel, m1, preimage, good_ots, {"test-rsa": tsr_a, "test-p256": tsr_b}),
                                           (second_rel, second, second_pre, pending.serialize(), {"test-rsa": tsr_a2, "test-p256": tsr_b2})):
            a = d.joinpath(*rel.split("/"))
            a.mkdir(parents=True)
            (a / "manifest.json").write_text(json.dumps(man, indent=2) + "\n", encoding="utf-8")
            (a / "root.preimage").write_bytes(pre)
            (a / "root.preimage.ots").write_bytes(ots_b)
            for tname, data in toks.items():
                (a / f"root.preimage.{tname}.tsr").write_bytes(data)
        (d / "index.jsonl").write_text("".join(json.dumps(x, separators=(",", ":")) + "\n" for x in lines), encoding="utf-8")
        (d / "expected.json").write_text(json.dumps({**common, "all": True, **expected}, indent=1) + "\n",
                                         encoding="utf-8")

    line1 = {"created": m1["created"], "root": m1["root"], "size": m1["size"], "path": first_rel}
    line2 = {"created": m2["created"], "root": m2["root"], "size": m2["size"], "path": second_rel}
    anchor_set("set-valid", {"description": ("Two anchors an hour apart, listed in index.jsonl, the second linked to the first; "
                                             "its OpenTimestamps proof still pending, so its row is a warning"), "outcome": "valid",
                             "warning": [f"anchor_set.{second_rel}"]}, m2, [line1, line2])
    broken = {**m2, "previous": {"path": first_rel, "root": sha256(b"another root").hex()}}
    anchor_set("set-broken-link", {"description": "The second anchor links to a root the first does not have", "outcome": "invalid",
                                   "failing": ["anchor_set.index"]}, broken, [line1, line2])
    anchor_set("set-unlisted", {"description": "index.jsonl lists only the first anchor: a warning", "outcome": "valid",
                                "warning": ["anchor_set.index"]}, m2, [line1])

    def prove_case(name: str, content: bytes, expected: dict) -> None:
        d = out / name
        d.mkdir(parents=True)
        (d / "expected.json").write_text(json.dumps({**common, "anchors": "../set-valid", "prove_sha256": sha256(content).hex(), **expected},
                                                    indent=1) + "\n", encoding="utf-8")

    prove_case("prove-earliest", LEDGER_REPO["docs/decisions.d/2026-10-16-example.md"],
               {"description": "A fragment named in both anchors of set-valid: the earliest, 080411Z, holds", "outcome": "valid"})
    prove_case("prove-later-only", b"| 2026-10-17 | later |\n",
               {"description": ("Content named only in the second anchor, whose OpenTimestamps proof is pending: its tokens hold, "
                                "and its row is a warning"), "outcome": "valid", "warning": [f"prove.{second_rel}"]})
    prove_case("prove-nowhere", b"never anchored\n",
               {"description": "Content no anchor names: indeterminate", "outcome": "indeterminate"})


def build_merkle() -> None:
    """Inclusion proofs: RFC 9162 and the explicit scheme, and their failures."""
    from fmverify import merkle

    out = FIX / "merkle"
    if out.exists():
        shutil.rmtree(out)
    leaves = [b"FundingMachine verifier fixture leaf %d\n" % i for i in range(7)]
    root = merkle.tree_hash(leaves)

    def proof(i: int, size: int = 7) -> dict:
        return {"scheme": "rfc9162-sha256", "leaf_index": i, "tree_size": size,
                "path": [h.hex() for h in merkle.inclusion_path(leaves[:size], i)], "root": merkle.tree_hash(leaves[:size]).hex()}

    def case(name: str, p: dict, leaf: bytes, expected: dict) -> None:
        d = out / name
        d.mkdir(parents=True)
        (d / "proof.json").write_text(json.dumps(p, indent=1) + "\n", encoding="utf-8")
        (d / "leaf.txt").write_bytes(leaf)
        (d / "expected.json").write_text(json.dumps({"leaf_file": "leaf.txt", **expected}, indent=1) + "\n", encoding="utf-8")

    case("rfc9162-valid", proof(5), leaves[5], {"description": "Leaf 5 of a tree of 7", "root": root.hex(), "outcome": "valid"})
    case("rfc9162-wrong-leaf", proof(5), leaves[4], {"description": "Another leaf with leaf 5's path", "outcome": "invalid",
                                                    "failing": ["merkle.root"]})
    case("rfc9162-wrong-index", dict(proof(5), leaf_index=4), leaves[5], {"description": "The right path under the wrong index",
                                                                          "outcome": "invalid", "failing": ["merkle.root"]})
    case("rfc9162-other-root", proof(5), leaves[5], {"description": "A valid proof, but not under the anchored root given",
                                                    "root": merkle.tree_hash(leaves[:6]).hex(), "outcome": "invalid",
                                                    "failing": ["merkle.anchored_root"]})
    case("rfc9162-path-too-long", dict(proof(5), path=proof(5)["path"] + ["00" * 32]), leaves[5],
         {"description": "A path longer than the tree is deep", "outcome": "invalid", "failing": ["merkle.proof"]})
    case("rfc9162-size-held", proof(5), leaves[5],
         {"description": "Leaf 5 of 7, with the tree size held from elsewhere, which fixes the position", "root": root.hex(),
          "tree_size": 7, "outcome": "valid"})
    case("rfc9162-other-size", dict(proof(5), tree_size=8), leaves[5],
         {"description": ("Leaf 5's path, claiming a tree of 8: the path has the same shape, so it reproduces the root, but the "
                          "size held with the root is 7"), "root": root.hex(), "tree_size": 7, "outcome": "invalid",
          "failing": ["merkle.tree_size"]})
    sibling = sha256(b"sibling")
    case("explicit-valid", {"scheme": "explicit-sha256", "leaf_prefix": "00", "node_prefix": "01",
                            "steps": [{"side": "right", "hash": sibling.hex()}],
                            "root": sha256(b"\x01" + sha256(b"\x00" + leaves[0]) + sibling).hex()}, leaves[0],
         {"description": "The explicit scheme with domain separation: valid, with a warning that it binds no position",
          "outcome": "valid", "warning": ["merkle.scheme"]})


def build_roots() -> None:
    """A tenant's hourly root records as a chain, and ways to break it."""
    import base64
    import copy

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from fmverify import jcs
    from fmverify.base58 import ed25519_did_key

    out = FIX / "roots"
    if out.exists():
        shutil.rmtree(out)
    tenant = Ed25519PrivateKey.from_private_bytes(sha256(b"fm-verify test tenant key"))
    other = Ed25519PrivateKey.from_private_bytes(sha256(b"fm-verify test other key"))

    def raw(k) -> bytes:
        return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    def sign(rec: dict, k) -> dict:
        rec = {x: y for x, y in rec.items() if x != "sig"}
        msg = ("ledger-root/v0:" + sha256(jcs.dumps(rec)).hex()).encode()
        return {**rec, "sig": base64.urlsafe_b64encode(k.sign(msg)).rstrip(b"=").decode()}

    def chain(hours: list[int], key=tenant) -> list[dict]:
        recs, prev = [], "0" * 64
        for i, h in enumerate(hours):
            rec = sign({"contract": "ledger-root/v0", "tenant_id": "fixture",
                        "window": {"start": f"2026-10-16T{h:02d}:00:00.000Z", "end": f"2026-10-16T{h + 1:02d}:00:00.000Z"},
                        "size": 3 + i, "root": sha256(b"hour %d" % h).hex(), "prev_root": prev, "key_id": sha256(raw(tenant)).hex()}, key)
            recs.append(rec)
            prev = sha256(jcs.dumps(rec)).hex()
        return recs

    good = chain([8, 9, 11, 12, 15])
    did = ed25519_did_key(raw(tenant))

    def case(name: str, recs: list[dict], expected: dict) -> None:
        d = out / name
        d.mkdir(parents=True)
        (d / "roots.json").write_text(json.dumps({"records": recs}, indent=1) + "\n", encoding="utf-8")
        (d / "expected.json").write_text(json.dumps({"key": did, **expected}, indent=1) + "\n", encoding="utf-8")

    case("valid", good, {"description": "Five hours with events (10, 13 and 14 had none), linked and signed", "outcome": "valid"})
    case("hour-dropped", good[:2] + good[3:], {"description": "The record of 11:00 removed", "outcome": "invalid", "failing": ["roots.links"]})
    case("re-ordered", [good[0], good[2], good[1]] + good[3:], {"description": "Two records swapped", "outcome": "invalid", "failing": ["roots.links"]})
    altered = copy.deepcopy(good)
    altered[2]["size"] += 1
    case("record-altered", altered, {"description": "One record's size changed after signing", "outcome": "invalid",
                                     "failing": ["roots.links", "roots.signatures"]})
    case("signed-by-another-key", chain([8, 9, 11, 12, 15], key=other),
         {"description": "Records naming the tenant key, signed by another", "outcome": "invalid", "failing": ["roots.signatures"]})
    case("from-the-middle", good[2:], {"description": "A later stretch of the chain: valid, with a note that earlier records were not given",
                                       "outcome": "valid"})


def build_acceptance() -> None:
    """Acceptance proofs (ledger-acceptance/v0, the Provenance Ledger's docs/ANCHORING.md, "Acceptance records"), as
    GET /api/acceptance answers a tenant, over one fixture hour with this repository's own test keys: the hour's root
    record and acceptance record, anchored with another tenant's root record, the root stamped by both test
    authorities and committed in regtest block 3 (``hour.json``, as GET /api/anchors?hour= answers it)."""
    import base64
    import copy
    import datetime as _dt

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from fmverify import jcs, merkle
    from fmverify.base58 import ed25519_did_key

    out = FIX / "acceptance"
    if out.exists():
        shutil.rmtree(out)
    tenant = Ed25519PrivateKey.from_private_bytes(sha256(b"fm-verify test tenant key"))
    other = Ed25519PrivateKey.from_private_bytes(sha256(b"fm-verify test other key"))

    def raw(k) -> bytes:
        return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    def b64url(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

    def signed(rec: dict, contract: str, k, key_of=None) -> dict:
        rec = {x: y for x, y in rec.items() if x != "sig"}
        rec["key_id"] = sha256(raw(key_of or k)).hex()
        return {**rec, "sig": b64url(k.sign((contract + ":" + sha256(jcs.dumps(rec)).hex()).encode()))}

    window = {"start": "2026-10-16T08:00:00.000Z", "end": "2026-10-16T09:00:00.000Z"}
    events = [sha256(b"acceptance fixture event %d" % i).hex() for i in range(5)]
    times = ["2026-10-16T08:02:11.004512Z", "2026-10-16T08:17:40.250000Z", "2026-10-16T08:31:07.123456Z",
             "2026-10-16T08:44:59.999999Z", "2026-10-16T08:59:59.000001Z"]
    target = 2

    def leaf(e: str, t: str) -> bytes:
        return bytes.fromhex(e) + t.encode()

    root_record = signed({"contract": "ledger-root/v0", "tenant_id": "fixture", "window": window, "size": len(events),
                          "root": merkle.tree_hash([bytes.fromhex(e) for e in events]).hex(), "prev_root": "0" * 64}, "ledger-root/v0", tenant)
    other_root = signed({"contract": "ledger-root/v0", "tenant_id": "other", "window": window, "size": 2,
                         "root": sha256(b"another tenant's hour").hex(), "prev_root": "0" * 64}, "ledger-root/v0", other)

    def acceptance(evs: list[str], ts: list[str], k=tenant, key_of=None, root_rec: dict = root_record) -> dict:
        return signed({"contract": "ledger-acceptance/v0", "tenant_id": "fixture", "window": window, "size": len(evs),
                       "root_record": sha256(jcs.dumps(root_rec)).hex(),
                       "accepted_root": merkle.tree_hash([leaf(e, t) for e, t in zip(evs, ts)]).hex()},
                      "ledger-acceptance/v0", k, key_of)

    record = acceptance(events, times)
    # The hour's anchored tree: each tenant's root record, then its acceptance record, by tenant_id.
    anchor_leaves = [sha256(jcs.dumps(root_record)), sha256(jcs.dumps(record)), sha256(jcs.dumps(other_root))]
    anchor_root = merkle.tree_hash(anchor_leaves)
    anchor = {"root": anchor_root.hex(), "size": 3, "leaf_index": 1, "audit_path": [h.hex() for h in merkle.inclusion_path(anchor_leaves, 1)]}

    path_ops = [append(sha256(b"acceptance anchor nonce")[:16]), SHA256, prepend(sha256(b"acceptance calendar sibling")), SHA256,
                prepend(bytes.fromhex("0100000001") + bytes(36) + bytes.fromhex("00ffffffff01") + bytes(8) + bytes.fromhex("226a20")),
                append(bytes(4)), SHA256, SHA256] + merkle_ops([sha256d(b"acceptance block sibling")], 0)
    prev, headers = bytes(32), []
    for height in range(6):
        h = mine_regtest(prev, run(anchor_root, path_ops) if height == 3 else sha256d(b"acceptance regtest %d" % height),
                         1792141800 + 600 * height)
        headers.append(h)
        prev = sha256d(h)
    (REG / "acceptance-headers-0-5.bin").write_bytes(b"".join(headers))
    ots_proof = ots.DetachedTimestamp(SHA256, chain(anchor_root, path_ops, bitcoin_attestation(3))).serialize()

    k1, c1, ica = tsa_fixtures.test_authority()
    k2, c2, _ = tsa_fixtures.test_authority_second()

    def hour_record(first_time=_dt.datetime(2026, 10, 16, 9, 5, 0, tzinfo=_dt.timezone.utc), stated_first: str | None = None,
                    root: str | None = None) -> dict:
        second_time = _dt.datetime(2026, 10, 16, 9, 5, 2, tzinfo=_dt.timezone.utc)
        t1 = tsa_fixtures.token(k1, c1, [c1, ica], b"", serial=8101, sig="rsa", imprint_value=anchor_root, gen_time=first_time)
        t2 = tsa_fixtures.token(k2, c2, [c2], b"", serial=8201, sig="ecdsa", imprint_value=anchor_root, gen_time=second_time)
        return {"window_start": window["start"], "root": root or anchor_root.hex(), "size": 3,
                "bitcoin": {"status": "attested", "attestations": [{"height": 3, "merkle_root": parse_header(headers[3]).merkle_root[::-1].hex()}],
                            "pending_calendars": []},
                "opentimestamps_b64": base64.b64encode(ots_proof).decode(),
                "rfc3161": [{"authority": "FM Verify Test TSA RSA", "gen_time": stated_first or first_time.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                             "token_b64": base64.b64encode(t1).decode()},
                            {"authority": "FM Verify Second Test TSA", "gen_time": "2026-10-16T09:05:02.000Z",
                             "token_b64": base64.b64encode(t2).decode()}]}

    def proof(rec=record, at: str = times[target], anchored: dict | None = anchor, evs=events, ts=times, index: int = target) -> dict:
        return {"event_hash": evs[index], "received_at": at, "record": rec, "leaf_index": index,
                "audit_path": [h.hex() for h in merkle.inclusion_path([leaf(e, t) for e, t in zip(evs, ts)], index)], "anchor": anchored}

    did = ed25519_did_key(raw(tenant))
    common = {"key": did, "network": "regtest", "headers_chain": [{"path": "../../bitcoin/regtest/acceptance-headers-0-5.bin", "start": 0}],
              "roots": ["../../rfc3161/pki/root.pem", "../../ledger-anchors/pki/second-root.pem"]}

    def case(name: str, p: dict, expected: dict, root_rec: dict | None = None, hour: dict | None = None) -> None:
        d = out / name
        d.mkdir(parents=True)
        exp = {**common, **expected, "proof": "acceptance.json"}
        (d / "acceptance.json").write_text(json.dumps(p, indent=1) + "\n", encoding="utf-8")
        if root_rec is not None:
            (d / "root-record.json").write_text(json.dumps(root_rec, indent=1) + "\n", encoding="utf-8")
            exp["root_record"] = "root-record.json"
        if hour is not None:
            (d / "hour.json").write_text(json.dumps(hour, indent=1) + "\n", encoding="utf-8")
            exp["hour"] = "hour.json"
        (d / "expected.json").write_text(json.dumps({k: v for k, v in exp.items() if v is not None}, indent=1) + "\n", encoding="utf-8")

    case("valid", proof(), {"description": "An event's acceptance time, its signed hourly record, the hour's root record, and the anchored "
                                           "root with two authorities' tokens and a proof in regtest block 3", "outcome": "valid"},
         root_record, hour_record())
    case("valid-proof-only", proof(), {"description": "The answer alone, with the tenant key: the anchored root's proofs and the root "
                                                      "record were not given", "outcome": "valid"})
    case("valid-not-anchored", proof(anchored=None), {"description": "The hour is sealed but not anchored yet", "outcome": "valid"},
         root_record)
    case("no-key", proof(), {"description": "No tenant key: the signature is not checked", "outcome": "indeterminate", "key": None})
    case("no-record", {**proof(), "record": None, "leaf_index": None, "audit_path": None, "anchor": None},
         {"description": "An hour sealed before acceptance records began: nothing binds the time", "outcome": "indeterminate"})
    case("time-changed", proof(at="2026-10-16T08:31:07.123457Z"),
         {"description": "The acceptance time one microsecond later than the ledger signed", "outcome": "invalid",
          "failing": ["acceptance.inclusion"]})
    case("time-written-otherwise", proof(at="2026-10-16T08:31:07.123Z"),
         {"description": "The acceptance time in milliseconds, not as the record binds it", "outcome": "invalid", "failing": ["acceptance.form"]})
    late = times[:4] + ["2026-10-16T09:00:00.000001Z"]
    case("time-outside-the-hour", proof(rec=acceptance(events, late), at=late[4], ts=late, index=4, anchored=None),
         {"description": "A signed record binding an event to a time after its hour", "outcome": "invalid", "failing": ["acceptance.window"]})
    altered = copy.deepcopy(record)
    altered["accepted_root"] = sha256(b"another hour's times").hex()
    case("record-altered", proof(rec=altered),
         {"description": "The record's accepted_root changed after signing", "outcome": "invalid",
          "failing": ["acceptance.signature", "acceptance.inclusion", "acceptance.anchor_inclusion"]})
    case("signed-by-another-key", proof(rec=acceptance(events, times, k=other, key_of=tenant), anchored=None),
         {"description": "A record naming the tenant key, signed by another", "outcome": "invalid", "failing": ["acceptance.signature"]})
    case("another-root-record", proof(), {"description": "The root record given is another tenant's", "outcome": "invalid",
                                          "failing": ["acceptance.root_record"]}, other_root)
    case("hour-of-another-root", proof(), {"description": "The hour's public record names another anchored root", "outcome": "invalid",
                                           "failing": ["acceptance.hour"]},
         hour=hour_record(root=sha256(b"another anchored root").hex()))
    case("token-before-acceptance", proof(),
         {"description": "An authority stamped the anchored root at 07:59, before the event's acceptance time", "outcome": "invalid",
          "failing": ["acceptance.order"]},
         hour=hour_record(first_time=_dt.datetime(2026, 10, 16, 7, 59, 0, tzinfo=_dt.timezone.utc)))
    case("token-time-misstated", proof(), {"description": "The hour's record states another time than its first token's",
                                           "outcome": "invalid", "failing": ["acceptance.rfc3161.0.gen_time"]},
         hour=hour_record(stated_first="2026-10-16T09:04:00.000Z"))


def handover(keys: list, times: list[str], tenant_id: str = "fixture", leaks: tuple = (), signers: list | None = None) -> dict:
    """The ``key_handover`` of ledger-certificate/v0.3 and record-certificate/v0.2 (the Ledger's docs/KEYS.md, Rotating
    a tenant key): each key of ``keys`` makes the next one active at its time in ``times``. ``signers`` signs in their place."""
    import base64

    from cryptography.hazmat.primitives import serialization

    from fmverify import jcs

    raws = [k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) for k in keys]
    b64url = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()  # noqa: E731
    events = []
    for n, at in enumerate(times):
        statement = {"contract": "ledger-key-event/v0", "tenant_id": tenant_id, "key_id": sha256(raws[n + 1]).hex(), "public_key": b64url(raws[n + 1]),
                     "event": "activated", "previous_key_id": sha256(raws[n]).hex(), "at": at}
        sig = (signers or keys)[n].sign(("ledger-key-event/v0:" + sha256(jcs.dumps(statement)).hex()).encode())
        events.append({"statement": statement, "sig": b64url(sig), "signer_compromised_at": leaks[n] if n < len(leaks) else None})
    return {"root_public_key": b64url(raws[0]), "events": events}


def build_certificates(writer, prefix: str = "", headers_name: str = "certificate-headers-0-5.bin", fresh: bool = True,
                       core_only: bool = False) -> None:
    """ledger-certificate/v0 credentials, issued here from the Provenance Ledger
    session's published documents with this repository's own test keys, over
    a fixture chain of tools/chain_fixtures.py. With ``core_only``, only the
    valid cases and the overstated map, named with ``prefix``."""
    import base64
    import copy
    import datetime as _dt

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from fmverify import jcs, ledger_events, merkle
    from fmverify.base58 import b58encode, ed25519_did_key
    from fmverify.certificate import EIDAS_STATEMENT, ORIGINS, SCOPE_STATEMENT, SIGNATURE_MEANING, percentages

    out = FIX / "certificate"
    if fresh and out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True, exist_ok=True)

    def key(seed: str) -> Ed25519PrivateKey:
        return Ed25519PrivateKey.from_private_bytes(sha256(seed.encode()))

    def raw(k) -> bytes:
        from cryptography.hazmat.primitives import serialization

        return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    def b64url(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

    tenant, other = key("fm-verify test tenant key"), key("fm-verify test other key")
    did = ed25519_did_key(raw(tenant))

    # The hour: the fixture chain's events, accepted in order; the sign event is the last.
    chain_events = writer.events
    events = [bytes.fromhex(chain_fixtures.event_hash(e)) for e in chain_events]
    signed_index = len(events) - 1
    result = ledger_events.validate_chain(chain_events)
    assert result.ok, result.message
    amap = ledger_events.authorship_map(result.state, len(chain_events), result.head)
    sign_ev, genesis = chain_events[-1], chain_events[0]["payload"]["genesis"]

    def record_for(k, root_bytes: bytes, tenant_id: str = "fixture", signer=None) -> dict:
        rec = {"contract": "ledger-root/v0", "tenant_id": tenant_id,
               "window": {"start": "2026-10-16T08:00:00.000Z", "end": "2026-10-16T09:00:00.000Z"},
               "size": len(events), "root": root_bytes.hex(), "prev_root": "0" * 64, "key_id": sha256(raw(k)).hex()}
        msg = ("ledger-root/v0:" + sha256(jcs.dumps(rec)).hex()).encode()
        rec["sig"] = b64url((signer or k).sign(msg))
        return rec

    hour_root = merkle.tree_hash(events)
    record = record_for(tenant, hour_root)
    other_record = record_for(other, sha256(b"another tenant's hour"), tenant_id="other")
    anchor_leaves = [sha256(jcs.dumps(record)), sha256(jcs.dumps(other_record))]  # sorted by tenant_id: fixture, other
    anchor_root = merkle.tree_hash(anchor_leaves)

    # The anchor: a regtest block 3 commits to the anchored root; the test authority signs it.
    path_ops = [append(sha256(b"certificate anchor nonce")[:16]), SHA256, prepend(sha256(b"certificate calendar sibling")), SHA256,
                prepend(bytes.fromhex("0100000001") + bytes(36) + bytes.fromhex("00ffffffff01") + bytes(8) + bytes.fromhex("226a20")),
                append(bytes(4)), SHA256, SHA256] + merkle_ops([sha256d(b"certificate block sibling")], 0)
    prev, headers = bytes(32), []
    for height in range(6):
        h = mine_regtest(prev, run(anchor_root, path_ops) if height == 3 else sha256d(b"certificate regtest %d" % height),
                         1760200000 + 600 * height)
        headers.append(h)
        prev = sha256d(h)
    (REG / headers_name).write_bytes(b"".join(headers))
    ots_proof = ots.DetachedTimestamp(SHA256, chain(anchor_root, path_ops, bitcoin_attestation(3))).serialize()

    tsa_k, tsa_cert, ica = tsa_fixtures.test_authority()
    gen_time = _dt.datetime(2026, 10, 16, 9, 5, 0, tzinfo=_dt.timezone.utc)

    def tsr(value: bytes) -> bytes:
        return tsa_fixtures.token(tsa_k, tsa_cert, [tsa_cert, ica], b"", serial=3001, sig="rsa", imprint_value=value, gen_time=gen_time)

    def anchor_block(token: bytes, ots_status: str = "bitcoin", ots_block=3, gen_time_text: str = "2026-10-16T09:05:00Z") -> dict:
        return {"contract": "ledger-anchor/v0", "root": anchor_root.hex(), "size": 2, "leaf_index": 0,
                "audit_path": [h.hex() for h in merkle.inclusion_path(anchor_leaves, 0)],
                "opentimestamps": {"proof_b64": base64.b64encode(ots_proof).decode(), "status": ots_status, "bitcoin_block": ots_block},
                "rfc3161": [{"authority": "FM Verify Test TSA RSA", "url": "http://tsa.example.org", "token_b64": base64.b64encode(token).decode(),
                             "gen_time": gen_time_text}]}

    exported = chain_fixtures.EXPORTED
    used_tools = sorted({(e["actor"]["tool_name"], e["actor"]["model_id"]) for e in chain_events if e["actor"]["kind"] == "tool"},
                        key=lambda t: (t[0], t[1] or ""))
    st = result.state
    bound = {e["payload"]["binding_id"]: e for e in chain_events if e["type"] == "evidence.bind"}
    subject = {
        "type": "DocumentWritingRecord", "contract": "ledger-certificate/v0", "scope_statement": SCOPE_STATEMENT,
        "tenant_id": st.tenant_id, "doc_id": st.doc_id,
        "document": {"exported_sha256": sign_ev["payload"]["exported"]["sha256"], "media_type": sign_ev["payload"]["exported"]["media_type"],
                     "byte_length": sign_ev["payload"]["exported"]["byte_length"], "doc_hash": sign_ev["doc_hash"],
                     "key_commitment": genesis["key_commitment"]},
        "signed": {"seq": sign_ev["seq"], "event_hash": events[signed_index].hex(), "ts": sign_ev["ts"],
                   "actor_id": sign_ev["actor"]["id"], "declaration_hash": sign_ev["payload"]["declaration_hash"]},
        "chain": {"first_event_hash": events[0].hex(), "events": len(chain_events),
                  "sessions": [{"session_id": sid, "key_id": v["key_id"], "public_key": v["public_key"], "client": v["client"],
                                "opened_seq": v["opened_seq"], "closed_seq": v["closed_seq"]} for sid, v in st.sessions.items()]},
        "authorship": {"contract": "authorship-map/v0", "map_sha256": sha256(jcs.dumps(amap)).hex(), "unit": "unicode_code_point",
                       **{k: amap[k] for k in ("document", "sections", "fidelity", "activity")}},
        "tools": [{"tool_name": name, "model_id": model} for name, model in used_tools],
        "evidence": {"statements": len(st.statements), "statements_with_evidence": len(set(st.bindings.values())),
                     "bindings": [{"binding_id": b, "statement_id": owner, "bound_seq": bound[b]["seq"],
                                   **{k: bound[b]["payload"][k] for k in ("source", "date", "licence", "page_hash", "quoted_span")}}
                                  for b, owner in sorted(st.bindings.items(), key=lambda kv: bound[kv[0]]["seq"])]},
        "ledger_root": {"record": record, "leaf_index": signed_index,
                        "audit_path": [h.hex() for h in merkle.inclusion_path(events, signed_index)], "anchor": anchor_block(tsr(anchor_root))},
    }

    def issue(subj: dict, signer=tenant, vm_did: str | None = None) -> dict:
        cred = {"@context": ["https://www.w3.org/ns/credentials/v2"], "id": "urn:uuid:3c2f1e0d-0000-4000-8000-00000000c0de",
                "type": ["VerifiableCredential", "ProvenanceCertificate"], "issuer": {"id": vm_did or did, "name": "Provenance Ledger"},
                "validFrom": "2026-10-16T09:10:00.000Z", "credentialSubject": subj}
        vm = vm_did or did
        config = {"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "created": "2026-10-16T09:10:00.000Z",
                  "verificationMethod": f"{vm}#{vm[len('did:key:'):]}", "proofPurpose": "assertionMethod", "@context": cred["@context"]}
        sig = signer.sign(sha256(jcs.dumps(config)) + sha256(jcs.dumps(cred)))
        cred["proof"] = {**config, "proofValue": "z" + b58encode(sig)}
        return cred

    common = {"network": "regtest", "headers_chain": [{"path": f"../../bitcoin/regtest/{headers_name}", "start": 0}],
              "roots": ["../../rfc3161/pki/root.pem"]}

    def case(name: str, cred: dict, expected: dict, file_bytes: bytes | None = exported, events_doc: list | None = None) -> None:
        d = out / (prefix + name)
        d.mkdir()
        (d / "certificate.json").write_text(json.dumps(cred, indent=1) + "\n", encoding="utf-8")
        exp = {**common, **expected}
        if events_doc is not None:
            (d / "events.json").write_text(json.dumps({"contract": events_doc[-1]["contract"], "events": events_doc}, indent=1) + "\n",
                                           encoding="utf-8")
            exp["events"] = "events.json"
        if file_bytes is not None:
            (d / "exported.txt").write_bytes(file_bytes)
            exp["file"] = "exported.txt"
        (d / "expected.json").write_text(json.dumps(exp, indent=1) + "\n", encoding="utf-8")

    def variant(**changes) -> dict:
        subj = copy.deepcopy(subject)
        for path, value in changes.items():
            target = subj
            keys = path.split("__")
            for k in keys[:-1]:
                target = target[int(k)] if k.isdigit() else target[k]
            target[keys[-1]] = value
        return subj

    case("valid-anchored", issue(subject), {"description": "Anchored certificate, the exported file presented", "outcome": "valid"})
    case("valid-with-chain", issue(subject), {"description": "Anchored certificate, the exported file and the event chain presented: all seven steps run",
                                              "outcome": "valid"}, events_doc=chain_events)
    inflated = copy.deepcopy(amap)
    source = "tool_generated" if amap["document"]["counts"]["tool_generated"] else "imported"
    moved = inflated["document"]["counts"][source]
    inflated["document"]["counts"]["human_typed"] += moved
    inflated["document"]["counts"][source] = 0
    inflated["document"]["percent"] = percentages(inflated["document"]["counts"], ORIGINS, inflated["document"]["total"])
    case("authorship-overstated", issue(variant(authorship={**subject["authorship"], "document": inflated["document"],
                                                            "map_sha256": sha256(jcs.dumps(inflated)).hex()})),
         {"description": ("The issuer signed a document total crediting the tool's text to the person; only the chain shows it"
                          if source == "tool_generated" else
                          "The issuer signed a document total crediting text changed while capture was off to the person; only the chain shows it"),
          "outcome": "invalid", "failing": ["certificate.authorship_map"]}, events_doc=chain_events)
    if "meaning" in sign_ev["payload"]:
        # ledger-certificate/v0.1 (the Ledger's docs/CERTIFICATE.md, Version 0.1): a sign event that carries a meaning
        # is certified with it and the printed name's keyed hash in the signed block.
        signed01 = {**subject["signed"], "meaning": sign_ev["payload"]["meaning"],
                    "signer_name_hash": sign_ev["payload"].get("signer_name_hash")}
        subject01 = {**subject, "contract": "ledger-certificate/v0.1", "signed": signed01}
        case("cert-v0.1-valid-with-chain", issue(subject01),
             {"description": "A ledger-certificate/v0.1 certificate, anchored, with the exported file and the event chain: the meaning "
                             "and the printed name's hash are the sign event's", "outcome": "valid"}, events_doc=chain_events)
        case("cert-v0.1-meaning-missing", issue({**subject01, "signed": {k: v for k, v in signed01.items() if k != "meaning"}}),
             {"description": "A v0.1 certificate without the meaning its contract requires", "outcome": "invalid",
              "failing": ["certificate.meaning"]})
        case("cert-v0.1-name-hash-malformed", issue({**subject01, "signed": {**signed01, "signer_name_hash": "Alex Example"}}),
             {"description": "A v0.1 certificate whose printed name hash is not a hash", "outcome": "invalid",
              "failing": ["certificate.meaning"]})
        case("cert-v0.1-meaning-misstated", issue({**subject01, "signed": {**signed01, "meaning": "approval"}}),
             {"description": "The issuer signed a meaning the sign event does not record; only the chain shows it", "outcome": "invalid",
              "failing": ["certificate.chain_statements"]}, events_doc=chain_events)
        # ledger-certificate/v0.2 (Version 0.2): ruling 17's two sentences, and the sign event's meaning and name hash.
        subject02m = {**subject01, "contract": "ledger-certificate/v0.2", "signature_meaning": SIGNATURE_MEANING,
                      "eidas_statement": EIDAS_STATEMENT}
        case("cert-v0.2-valid-with-chain", issue(subject02m),
             {"description": "A ledger-certificate/v0.2 certificate over a sign event that records a meaning: ruling 17's two sentences, "
                             "and the sign event's meaning and name hash", "outcome": "valid"}, events_doc=chain_events)
        case("cert-v0.2-meaning-without-hash", issue({**subject02m, "signed": {k: v for k, v in signed01.items() if k != "signer_name_hash"}}),
             {"description": "A v0.2 certificate stating the signer's meaning without the printed name's hash: v0.2 carries both or neither",
              "outcome": "invalid", "failing": ["certificate.meaning"]})
        case("cert-v0.2-meaning-omitted", issue({**subject02m, "signed": subject["signed"]}),
             {"description": "A v0.2 certificate leaving out the meaning the sign event records; only the chain shows it",
              "outcome": "invalid", "failing": ["certificate.chain_statements"]}, events_doc=chain_events)
        case("cert-v0.1-carrying-statements", issue({**subject01, "signature_meaning": SIGNATURE_MEANING, "eidas_statement": EIDAS_STATEMENT}),
             {"description": "A v0.1 certificate carrying v0.2's sentences: only v0.2 states them", "outcome": "invalid",
              "failing": ["certificate.signature_statement"]})
    else:
        subject02 = {**subject, "contract": "ledger-certificate/v0.2", "signature_meaning": SIGNATURE_MEANING,
                     "eidas_statement": EIDAS_STATEMENT}
        case("cert-v0.2-valid-with-chain", issue(subject02),
             {"description": "A ledger-certificate/v0.2 certificate over a sign event without a meaning: ruling 17's two sentences "
                             "word for word, no meaning and no name hash in the signed block", "outcome": "valid"}, events_doc=chain_events)
        case("cert-v0.2-signature-meaning-altered",
             issue({**subject02, "signature_meaning": "the signer approves this document."}),
             {"description": "The issuer signed another meaning for its own signature than ruling 17's", "outcome": "invalid",
              "failing": ["certificate.signature_statement"]})
        case("cert-v0.2-eidas-statement-missing", issue({k: v for k, v in subject02.items() if k != "eidas_statement"}),
             {"description": "A v0.2 certificate without the eIDAS statement", "outcome": "invalid",
              "failing": ["certificate.signature_statement"]})
        case("cert-v0.2-name-hash-without-meaning", issue({**subject02, "signed": {**subject["signed"], "signer_name_hash": None}}),
             {"description": "A v0.2 certificate with a printed name hash and no meaning: v0.2 carries both or neither",
              "outcome": "invalid", "failing": ["certificate.meaning"]})
        case("cert-v0-carrying-statements", issue({**subject, "signature_meaning": SIGNATURE_MEANING, "eidas_statement": EIDAS_STATEMENT}),
             {"description": "A v0 certificate carrying v0.2's sentences: only v0.2 states them", "outcome": "invalid",
              "failing": ["certificate.signature_statement"]})
        case("cert-v0.2-meaning-not-recorded", issue({**subject02, "signed": {**subject["signed"], "meaning": "authorship",
                                                                                "signer_name_hash": None}}),
             {"description": "A v0.2 certificate stating a meaning the sign event does not record; only the chain shows it",
              "outcome": "invalid", "failing": ["certificate.chain_statements"]}, events_doc=chain_events)
    if "meaning" in sign_ev["payload"]:
        grown = copy.deepcopy(writer)
        grown.open("later")
        grown.resync("later", changed=((grown.statements[0]["statement_id"], 0, 0, "Revised. "),))
        grown.sign("later", b"The next version of the document.\n", meaning="review")
        case("signed-again-later", issue(variant(ledger_root=None)), {"description": "The document was signed again in a later session: the certificate is still "
                                                    "about its own sign event, and says which signature that is", "outcome": "valid"},
             events_doc=grown.events)
    if core_only:
        return
    # ledger-certificate/v0.3 (Version 0.3): the tenant's key was replaced after the hour was sealed. The key that signed
    # the hour's root is the fixture tenant's, and the certificate's is the last one the handover makes active.
    second, third = key("fm-verify test tenant key, second"), key("fm-verify test tenant key, third")
    v03 = {**subject, "contract": "ledger-certificate/v0.3", "signature_meaning": SIGNATURE_MEANING, "eidas_statement": EIDAS_STATEMENT}
    one, two = "2026-10-16T09:05:00.000Z", "2026-10-16T09:08:00.000Z"

    def handed(name: str, description: str, given: dict | None, last=second, fails: str | None = "certificate.root_record",
               subj: dict = v03, **more) -> None:
        cred = issue({**subj, "key_handover": given} if given else subj, signer=last, vm_did=ed25519_did_key(raw(last)))
        case(name, cred, {"description": description, "outcome": "invalid" if fails else "valid", **({"failing": [fails]} if fails else {}),
                          "since": "0.6.0"}, **more)

    good = handover([tenant, second], [one])
    handed("cert-v0.3-one-handover", "A ledger-certificate/v0.3 certificate: the key that signed the hour's root handed over to the "
           "issuer's", good, fails=None)
    handed("cert-v0.3-two-handovers", "Two handovers, the first key reported leaked after it had signed its own, with the event chain",
           handover([tenant, second, third], [one, two], leaks=(two,)), last=third, fails=None, events_doc=chain_events)
    handed("cert-v0.3-not-anchored-yet", "Two handovers, in a certificate issued before its hour was anchored",
           handover([tenant, second, third], [one, two]), last=third, fails=None,
           subj={**v03, "ledger_root": {**v03["ledger_root"], "anchor": None}})
    handed("cert-v0.3-handover-missing", "A v0.3 certificate without the handover its contract requires", None)
    handed("cert-v0.3-no-root", "A v0.3 certificate whose hour has no root: there is nothing to hand over from", good,
           subj={**v03, "ledger_root": None})
    handed("cert-v0.3-signed-by-the-new-key", "The handover is signed by the key it makes active, not by the one it ends",
           handover([tenant, second], [one], signers=[second]))
    handed("cert-v0.3-another-tenants", "The handover names another tenant than the root record",
           handover([tenant, second], [one], tenant_id="other"))
    handed("cert-v0.3-inside-the-hour", "The first key had handed over before the end of the hour it sealed",
           handover([tenant, second], ["2026-10-16T08:59:59.999Z"]))
    handed("cert-v0.3-after-the-certificate", "The handover is later than the certificate", handover([tenant, second], ["2026-10-16T09:10:00.001Z"]))
    handed("cert-v0.3-by-a-leaked-key", "The first key was reported leaked at the very moment it handed over: that does not count",
           handover([tenant, second], [one], leaks=(one,)))
    handed("cert-v0.3-does-not-reach-the-issuer", "The handover leads to another key than the issuer's", good, last=third)
    handed("cert-v0.3-another-root-key", "The handover starts from another key than the one the root record names",
           handover([other, second], [one]))
    handed("cert-v0.3-no-handover-needed", "A v0.3 certificate whose root the issuer's own key signed: a handover of nothing",
           handover([tenant, second, tenant], [one, two]), last=tenant)
    handed("cert-v0.2-another-root-key", "A v0.2 certificate whose root an earlier key signed: v0.2 has no handover to explain it", None,
           subj={**v03, "contract": "ledger-certificate/v0.2"})
    case("tools-omitted", issue(variant(tools=[])),
         {"description": "The issuer signed a certificate naming no tool, where the chain records one", "outcome": "invalid",
          "failing": ["certificate.chain_statements"]}, events_doc=chain_events)
    # The issuer's own key signed these, the file presented is the one the certificate names, and the event hash, the root and the
    # authorship map are unchanged: only the sign event's payload.exported shows that another file was signed.
    swapped = exported.replace(b"exported", b"swapped for another")
    case("another-file-than-signed", issue(variant(document__exported_sha256=sha256(swapped).hex(), document__byte_length=len(swapped))),
         {"description": "The certificate names another file than the one the chain's sign event records, and that other file is presented",
          "outcome": "invalid", "failing": ["certificate.chain_statements"]}, file_bytes=swapped, events_doc=chain_events)
    case("another-media-type-than-signed", issue(variant(document__media_type="application/pdf")),
         {"description": "The certificate gives the file another media type than the chain's sign event records", "outcome": "invalid",
          "failing": ["certificate.chain_statements"]}, events_doc=chain_events)
    other_chain = chain_fixtures.Writer("fm-verify other chain")
    other_chain.open("s1", ("st-1", "approach", None))
    other_chain.insert("s1", "st-1", 0, "A different document.")
    other_chain.sign("s1", exported)
    case("chain-of-another-document", issue(subject),
         {"description": "The events presented are another document's", "outcome": "invalid", "failing": ["certificate.chain"]},
         events_doc=other_chain.events)
    case("valid-no-root-yet", issue(variant(ledger_root=None)),
         {"description": "Issued before its hour had a signed root (ledger_root null, as the Ledger's CERTIFICATE.md allows): steps 4 to 6 do not run",
          "outcome": "valid"})
    case("valid-not-anchored", issue(variant(ledger_root__anchor=None)),
         {"description": "Issued before the hour was anchored: steps 4 and 5 run, step 6 cannot", "outcome": "valid"})
    case("wrong-file", issue(subject), {"description": "The file presented is not the exported document", "outcome": "invalid",
                                        "failing": ["certificate.file"]}, file_bytes=exported.replace(b"exported", b"edited"))
    tampered = issue(subject)
    tampered["credentialSubject"]["doc_id"] = "0b7d1c52-5f1e-4c47-9a0e-6d1f6d3f2a11"
    case("tampered-after-signing", tampered, {"description": "The document id changed after the issuer signed", "outcome": "invalid",
                                              "failing": ["certificate.proof"]})
    case("signed-by-another-key", issue(subject, signer=other), {"description": "The issuer is named, but another key signed",
                                                                  "outcome": "invalid", "failing": ["certificate.proof"]})
    case("scope-statement-altered", issue(variant(scope_statement=SCOPE_STATEMENT.replace("does not detect AI", "detects no AI"))),
         {"description": "The issuer signed an altered scope statement", "outcome": "invalid", "failing": ["certificate.scope_statement"]})
    bad_percent = copy.deepcopy(subject["authorship"]["document"]["percent"])
    bad_percent["human_typed"], bad_percent["imported"] = "65.0", "17.0"
    case("percentages-inconsistent", issue(variant(authorship__document__percent=bad_percent)),
         {"description": "The issuer signed percentages that do not follow from the counts", "outcome": "invalid",
          "failing": ["certificate.authorship_arithmetic"]})
    wrong_record = record_for(tenant, hour_root, signer=other)
    case("root-record-wrong-signer", issue(variant(ledger_root__record=wrong_record, ledger_root__anchor=None)),
         {"description": "The hourly root record is signed by a key other than the issuer's", "outcome": "invalid",
          "failing": ["certificate.root_record"]})
    case("inclusion-wrong", issue(variant(ledger_root__leaf_index=17)),
         {"description": "The issuer signed a wrong position for the sign event", "outcome": "invalid", "failing": ["certificate.inclusion"]})
    case("leaf-index-not-a-number", issue(variant(ledger_root__leaf_index=str(signed_index))),
         {"description": ("The issuer signed the sign event's position as a string: the right digits, but not a number, "
                          "and a verifier does not read a signed field as something else"),
          "outcome": "invalid", "failing": ["certificate.inclusion"]})
    case("anchor-time-earlier-than-token", issue(variant(ledger_root__anchor=anchor_block(tsr(anchor_root), gen_time_text="2026-10-16T07:00:00Z"))),
         {"description": "The certificate states an earlier time than the authority's token", "outcome": "invalid",
          "failing": ["certificate.rfc3161.0.gen_time"]})
    case("anchor-token-over-other-root", issue(variant(ledger_root__anchor=anchor_block(tsr(sha256(b"some other root")))))  ,
         {"description": "The authority's token covers a different root", "outcome": "invalid", "failing": ["certificate.rfc3161.0"]})
    case("ots-status-overstated", issue(variant(ledger_root__anchor=anchor_block(tsr(anchor_root), ots_block=99))),
         {"description": "The certificate names a Bitcoin block the proof does not hold", "outcome": "invalid",
          "failing": ["certificate.opentimestamps.status"]})
    def pdf_case(name: str, data: bytes, expected: dict) -> None:
        d = out / name
        d.mkdir()
        (d / "certificate.pdf").write_bytes(data)
        exp = {**common, "certificate": "certificate.pdf", "file": "exported.txt", **expected}
        if exp["file"] is None:
            del exp["file"]
        else:
            (d / "exported.txt").write_bytes(exported)
        (d / "expected.json").write_text(json.dumps(exp, indent=1) + "\n", encoding="utf-8")

    good_json = (json.dumps(issue(subject), indent=1) + "\n").encode()
    pdf_case("pdf-classic", pdf_fixtures.classic(good_json),
             {"description": "The PDF form: certificate.json embedded, uncompressed", "outcome": "valid"})
    pdf_case("pdf-compressed", pdf_fixtures.compressed(good_json),
             {"description": "The PDF form, PDF 1.5: the file specification in an object stream, the embedded file deflated",
              "outcome": "valid"})
    other_json = (json.dumps(issue(variant(tools=[])), indent=1) + "\n").encode()
    pdf_case("pdf-two-attachments", pdf_fixtures.classic(good_json, [("certificate.json", good_json), ("certificate.json", other_json)]),
             {"description": "Two different embedded files both named certificate.json: refused", "outcome": "invalid",
              "failing": ["certificate.pdf"]})
    tampered_json = good_json.replace(b'"ledger-certificate/v0"', b'"ledger-certificate/v0" ', 1).replace(
        subject["doc_id"].encode(), subject["doc_id"][:-1].encode() + b"0", 1)
    pdf_case("pdf-updated-attachment", pdf_fixtures.with_update(pdf_fixtures.classic(good_json), tampered_json),
             {"description": ("An incremental update replaces the embedded certificate with an altered one: two versions, and "
                              "readers differ on which holds once the file is damaged, so neither is chosen; refused"),
              "outcome": "invalid", "failing": ["certificate.pdf"]})
    pdf_case("pdf-no-attachment", pdf_fixtures.classic(good_json, []),
             {"description": "A PDF carrying no certificate.json", "outcome": "invalid", "failing": ["certificate.pdf"]})

    if not prefix:
        # The full map as a file beside the certificate. The chain's own statements have no text here, so the certified
        # document is written to their lengths, one line feed between two statements, and one inside the first (a line
        # break in a paragraph), as the Ledger's rule for text/plain exports has it for the capture clients.
        laid = "\n".join(("The words of a statement,\nwith a break. " * (s["length"] // 40 + 1))[: s["length"]] for s in amap["statements"]).encode()
        by_writer = copy.deepcopy(subject["chain"])
        for session in by_writer["sessions"]:
            session["client"] = {**session["client"], "name": "capture-writer"}
        in_text = {"ledger_root": None, "chain": by_writer, "document__exported_sha256": sha256(laid).hex(), "document__byte_length": len(laid), "document__media_type": "text/plain"}

        def map_case(name: str, cred: dict, given: dict, expected: dict, file_bytes: bytes = laid) -> None:
            case(name, cred, {**expected, "authorship": "authorship.json"}, file_bytes)
            (out / name / "authorship.json").write_text(json.dumps(given, indent=1) + "\n", encoding="utf-8")

        map_case("authorship-map-valid", issue(variant(**in_text)), amap,
                 {"description": "The full authorship map given with the text document it describes: the map is the certified one, and its "
                                 "lengths fit the text", "outcome": "valid"})
        cert_json = (json.dumps(issue(variant(**in_text)), indent=1) + "\n").encode()
        pdf_case("authorship-map-in-pdf", pdf_fixtures.classic(cert_json, [("certificate.json", cert_json),
                                                                           ("authorship.json", (json.dumps(amap, indent=1) + "\n").encode()),
                                                                           ("application.txt", laid)]),
                 {"description": "A certificate PDF that carries the full authorship map and the text it covers beside certificate.json: one file gives every part",
                  "file": None,
                  "outcome": "valid"})
        map_case("authorship-map-text-written-otherwise", issue(variant(chain=by_writer, ledger_root=None)), amap,
                 {"description": "The full authorship map with a document its lengths do not fit, from a capture client: the map holds, the text is not marked, and the "
                                 "certificate stays valid", "outcome": "valid"}, exported)
        credited = copy.deepcopy(amap)
        mine = next(r for s in credited["statements"] for r in s["runs"] if r["origin"] == "tool_generated")
        mine["origin"] = "human_typed"
        map_case("authorship-map-altered", issue(variant(**in_text)), credited,
                 {"description": "The map given credits one of the tool's passages to the person: it is not the map the certificate covers",
                  "outcome": "invalid", "failing": ["certificate.authorship_file"]})
        map_case("authorship-map-contradicts-itself", issue(variant(**in_text, authorship__map_sha256=sha256(jcs.dumps(credited)).hex())), credited,
                 {"description": "The issuer signed a map whose runs do not give its own totals", "outcome": "invalid",
                  "failing": ["certificate.authorship_file"]})

    case("unknown-version", issue(variant(contract="ledger-certificate/v9")),
         {"description": "A contract version this verifier does not know: not verified", "outcome": "indeterminate"})


def build_record_certificates(writer) -> None:
    """record-certificate/v0 (the Provenance Ledger's docs/RECORD_CERTIFICATE.md), issued here with this
    repository's own test keys over a fixture chain of tools/chain_fixtures.py: the hour holds the chain's events,
    its signed root record is a leaf of an anchored root, two test authorities stamp that root, and regtest block 3
    commits to it through an OpenTimestamps path."""
    import base64
    import copy

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from fmverify import jcs, merkle
    from fmverify.record_certificate import EIDAS_STATEMENT, SCOPE_STATEMENT, SIGNATURE_MEANING, fold, inclusion_steps

    out = FIX / "record-certificate"
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)

    def key(seed: str) -> Ed25519PrivateKey:
        return Ed25519PrivateKey.from_private_bytes(sha256(seed.encode()))

    def raw(k) -> bytes:
        return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    def b64url(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

    tenant, other = key("fm-verify record certificate tenant key"), key("fm-verify record certificate other key")
    chain_events = writer.events
    events = [bytes.fromhex(chain_fixtures.event_hash(e)) for e in chain_events]
    head_index = len(events) - 1
    window = {"start": "2026-10-16T08:00:00.000Z", "end": "2026-10-16T09:00:00.000Z"}

    def root_record(k, root: bytes, tenant_id: str, size: int, signer=None) -> dict:
        rec = {"contract": "ledger-root/v0", "tenant_id": tenant_id, "window": window, "size": size, "root": root.hex(),
               "prev_root": "0" * 64, "key_id": sha256(raw(k)).hex()}
        rec["sig"] = b64url((signer or k).sign(("ledger-root/v0:" + sha256(jcs.dumps(rec)).hex()).encode()))
        return rec

    hour_root = merkle.tree_hash(events)
    record = root_record(tenant, hour_root, "fixture", len(events))
    other_record = root_record(other, sha256(b"another tenant's hour, record certificate"), "other", 3)
    leaves = [sha256(jcs.dumps(record)), sha256(jcs.dumps(other_record))]
    anchor_root = merkle.tree_hash(leaves)

    path_ops = [append(sha256(b"record certificate anchor nonce")[:16]), SHA256, prepend(sha256(b"record certificate calendar sibling")),
                SHA256, prepend(bytes.fromhex("0100000001") + bytes(36) + bytes.fromhex("00ffffffff01") + bytes(8) + bytes.fromhex("226a20")),
                append(bytes(4)), SHA256, SHA256] + merkle_ops([sha256d(b"record certificate block sibling")], 0)
    prev, headers = bytes(32), []
    for height in range(6):
        h = mine_regtest(prev, run(anchor_root, path_ops) if height == 3 else sha256d(b"record certificate regtest %d" % height),
                         1760300000 + 600 * height)
        headers.append(h)
        prev = sha256d(h)
    (REG / "record-certificate-headers-0-5.bin").write_bytes(b"".join(headers))
    ots_proof = ots.DetachedTimestamp(SHA256, chain(anchor_root, path_ops, bitcoin_attestation(3))).serialize()
    block = parse_header(headers[3])

    import datetime as _dt

    gen_time = _dt.datetime(2026, 10, 16, 9, 5, 0, tzinfo=_dt.timezone.utc)
    rsa_k, rsa_cert, ica = tsa_fixtures.test_authority()
    p256_k, p256_cert, _ = tsa_fixtures.test_authority_second()

    def tokens(value: bytes) -> list[dict]:
        return [{"authority": "FM Verify Test TSA RSA", "gen_time": "2026-10-16T09:05:00.000Z",
                 "token_b64": base64.b64encode(tsa_fixtures.token(rsa_k, rsa_cert, [rsa_cert, ica], b"", serial=5001, sig="rsa",
                                                                  imprint_value=value, gen_time=gen_time)).decode()},
                {"authority": "FM Verify Second Test TSA", "gen_time": "2026-10-16T09:05:00.000Z",
                 "token_b64": base64.b64encode(tsa_fixtures.token(p256_k, p256_cert, [p256_cert], b"", serial=5002, sig="ecdsa",
                                                                  imprint_value=value, gen_time=gen_time)).decode()}]

    last = chain_events[-1]
    cert = {
        "contract": "record-certificate/v0",
        "certificate_id": "urn:uuid:5e1f0c2a-0000-4000-8000-00000000c0de",
        "issued_at": "2026-10-16T10:00:00.000Z",
        "scope_statement": SCOPE_STATEMENT,
        "issuer": {"name": "Provenance Ledger", "public_key": raw(tenant).hex(), "key_id": sha256(raw(tenant)).hex()},
        "record": {"record_id": events[0].hex(), "tenant": "tp-" + sha256(("tenant-pseudonym/v0:" + sha256(raw(tenant)).hex()).encode()).hex()[:32],
                   "events": len(events), "sessions": len({e["session_id"] for e in chain_events}),
                   "event_contracts": sorted({e["contract"] for e in chain_events}),
                   "head": {"seq": last["seq"], "event_hash": events[head_index].hex(), "ts": last["ts"],
                            "received_at": "2026-10-16T08:21:00.000Z"}},
        "hour": {"window": window, "root": hour_root.hex(), "size": len(events), "leaf_index": head_index,
                 "head_to_root": inclusion_steps(head_index, len(events), [x.hex() for x in merkle.inclusion_path(events, head_index)]),
                 "root_record_b64": base64.b64encode(jcs.dumps(record)).decode(), "root_record_sha256": leaves[0].hex()},
        "anchor": {"root": anchor_root.hex(), "size": 2, "leaf_index": 0,
                   "record_to_anchor": inclusion_steps(0, 2, [x.hex() for x in merkle.inclusion_path(leaves, 0)]),
                   "rfc3161": tokens(anchor_root), "opentimestamps_b64": base64.b64encode(ots_proof).decode(),
                   "bitcoin": {"height": 3, "block_hash": block.hash_hex, "time": block.time_iso.replace("Z", ".000Z"),
                               "header": headers[3].hex(), "merkle_root": block.merkle_root.hex(),
                               "anchor_to_merkle_root": fold(path_ops)}},
        "procedure": ["# The commands of docs/RECORD_CERTIFICATE.md, The procedure: not printed in this fixture"],
    }
    common = {"network": "regtest", "headers_chain": [{"path": "../../bitcoin/regtest/record-certificate-headers-0-5.bin", "start": 0}],
              "roots": ["../../rfc3161/pki/root.pem", "../../ledger-anchors/pki/second-root.pem"]}

    def signed(c: dict, signer=tenant) -> tuple[bytes, bytes]:
        body = jcs.dumps(c)
        return body, signer.sign(body)

    def case(name: str, c: dict, expected: dict, body_sig: tuple[bytes, bytes] | None = None, pdf: bool = False,
             common_inputs: dict = common, events_doc: list | None = None, index: list | None = None,
             index_contract: str = "submission-index/v0") -> None:
        d = out / name
        d.mkdir()
        body, sig = body_sig or signed(c)
        exp = {**common_inputs, **expected}
        if index is not None:
            doc = {"contract": index_contract, "statement": "Record certificates issued, hashes only.",
                   "scope_statement": SCOPE_STATEMENT, "entries": index}
            (d / "index.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
            exp["index"] = "index.json"
        if pdf:
            (d / "certificate.pdf").write_bytes(pdf_fixtures.classic(body, [("certificate.json", body), ("certificate.sig", sig)]))
            exp["certificate"] = "certificate.pdf"
        else:
            (d / "certificate.json").write_bytes(body)
            (d / "certificate.sig").write_bytes(sig)
        if events_doc is not None:
            (d / "events.json").write_text(json.dumps({"contract": "ledger-event/v0", "events": events_doc}, indent=1) + "\n",
                                           encoding="utf-8")
            exp["events"] = "events.json"
        (d / "expected.json").write_text(json.dumps(exp, indent=1) + "\n", encoding="utf-8")

    def changed(**paths) -> dict:
        c = copy.deepcopy(cert)
        for path, value in paths.items():
            target = c
            keys = path.split("__")
            for k in keys[:-1]:
                target = target[int(k)] if k.isdigit() else target[k]
            target[keys[-1]] = value
        return c

    case("valid", cert, {"description": "A record certificate with its signature, checked against the regtest chain and the test authorities",
                         "outcome": "valid"})
    case("valid-pdf", cert, {"description": "The same certificate in its PDF form, certificate.json and certificate.sig attached",
                             "outcome": "valid"}, pdf=True)
    case("valid-with-chain", cert, {"description": "With the document's events: the record id, counts and head match the chain",
                                    "outcome": "valid"}, events_doc=chain_events)
    grown = copy.deepcopy(writer)
    grown.contract = "ledger-event/v0.1"
    grown.open("later")
    grown.resync("later", changed=((grown.statements[0]["statement_id"], 0, 0, "Revised. "),))
    grown.sign("later", b"The next version of the document.\n", meaning="review")
    case("signed-again-later", cert, {"description": "The record went on after this certificate, with a later version signed: the events "
                                      "to its head still match it", "outcome": "valid", "since": "0.5.0"}, events_doc=grown.events)
    case("events-cut-short", cert, {"description": "The events given stop before the certificate's head", "outcome": "invalid",
                                    "failing": ["record_certificate.chain"]}, events_doc=chain_events[:-1])
    case("no-bitcoin-source", cert, {"description": "No source of the reader's own for the block at height 3: indeterminate",
                                     "outcome": "indeterminate", "network": "regtest", "roots": common["roots"]},
         common_inputs={})
    body, sig = signed(cert)
    case("changed-after-signing", cert, {"description": "One count changed after signing: the signature no longer covers the bytes",
                                         "outcome": "invalid", "failing": ["record_certificate.signature"]},
         body_sig=(body.replace(b'"events":20', b'"events":21'), sig))
    pretty = json.dumps(cert, indent=1).encode()
    case("not-rfc8785", cert, {"description": "Signed, but not in RFC 8785 form: the contract signs the canonical bytes only",
                               "outcome": "invalid", "failing": ["record_certificate.form"]}, body_sig=(pretty, tenant.sign(pretty)))
    case("signed-by-another-key", cert, {"description": "certificate.sig made with a key that is not the issuer's",
                                         "outcome": "invalid", "failing": ["record_certificate.signature"]},
         body_sig=(body, other.sign(body)))
    case("scope-statement-altered", changed(scope_statement=SCOPE_STATEMENT.replace("does not detect AI", "detects no AI")),
         {"description": "The issuer signed another scope statement", "outcome": "invalid", "failing": ["record_certificate.scope_statement"]})
    case("head-not-at-its-index", changed(hour__leaf_index=head_index - 1),
         {"description": "The head's steps are those of leaf 19, the certificate says leaf 18", "outcome": "invalid",
          "failing": ["record_certificate.head_to_root"]})
    stranger = root_record(other, hour_root, "fixture", len(events))
    case("root-record-by-another-key", changed(hour__root_record_b64=base64.b64encode(jcs.dumps(stranger)).decode(),
                                               hour__root_record_sha256=sha256(jcs.dumps(stranger)).hex()),
         {"description": "The hour's root record is signed by another key: the issuer's key did not seal that hour", "outcome": "invalid",
          "failing": ["record_certificate.root_record", "record_certificate.record_to_anchor"]})
    wrong = tokens(sha256(b"another root"))
    case("token-for-another-root", changed(anchor__rfc3161=[cert["anchor"]["rfc3161"][0], wrong[1]]),
         {"description": "The second authority's token stamps another digest", "outcome": "invalid", "failing": ["record_certificate.rfc3161.1"]})
    bent = copy.deepcopy(cert["anchor"]["bitcoin"]["anchor_to_merkle_root"])
    bent[0] = {"prepend": bent[0]["append"], "append": bent[0]["prepend"]}
    case("bitcoin-steps-not-the-proofs", changed(anchor__bitcoin__anchor_to_merkle_root=bent),
         {"description": "The steps to the merkle root are not the OpenTimestamps proof's", "outcome": "invalid",
          "failing": ["record_certificate.opentimestamps"]})
    case("block-time-misstated", changed(anchor__bitcoin__time="2026-10-12T00:00:00.000Z"),
         {"description": "The certificate states a block time the header does not give", "outcome": "invalid",
          "failing": ["record_certificate.block_header"]})
    case("another-blocks-header", changed(anchor__bitcoin__header=headers[2].hex(), anchor__bitcoin__block_hash=parse_header(headers[2]).hash_hex),
         {"description": "The header of block 2 in place of block 3's", "outcome": "invalid",
          "failing": ["record_certificate.block_header", "record_certificate.bitcoin_block"]})
    case("unknown-contract", changed(contract="record-certificate/v9"),
         {"description": "A contract version this verifier does not read: not verified", "outcome": "indeterminate"})
    plain = [dict(x, gen_time="2026-10-16T09:05:00Z") for x in cert["anchor"]["rfc3161"]]
    case("token-time-written-otherwise", changed(anchor__rfc3161=plain),
         {"description": "The tokens' times written as the same instants without fractional seconds: they hold", "outcome": "valid"})
    reversing = path_ops[:2] + [ots.Op(0xF2), ots.Op(0xF2)] + path_ops[2:]
    assert run(anchor_root, reversing) == run(anchor_root, path_ops)
    other_proof = ots.DetachedTimestamp(SHA256, chain(anchor_root, reversing, bitcoin_attestation(3))).serialize()
    case("ots-path-other-operation", changed(anchor__opentimestamps_b64=base64.b64encode(other_proof).decode()),
         {"description": "The proof's path to the block reverses the message twice: an operation the steps cannot write",
          "outcome": "invalid", "failing": ["record_certificate.opentimestamps"]})

    # The public submission index (docs/RECORD_CERTIFICATE.md, The submission index).
    def entry(c: dict, body: bytes, **over) -> dict:
        e = {"record_id": c["record"]["record_id"], "tenant": c["record"]["tenant"], "certificate_id": c["certificate_id"],
             "certificate_sha256": sha256(body).hex(), "certificate_contract": c["contract"], "issued_at": c["issued_at"],
             "events": c["record"]["events"], "head_seq": c["record"]["head"]["seq"], "hour": c["hour"]["window"]["start"],
             "anchor_root": c["anchor"]["root"], "bitcoin": {"height": c["anchor"]["bitcoin"]["height"],
                                                            "block_hash": c["anchor"]["bitcoin"]["block_hash"]}}
        return {**e, **over}

    neighbour = changed(certificate_id="urn:uuid:5e1f0c2a-0000-4000-8000-00000000c0df", issued_at="2026-10-16T09:30:00.000Z")
    others = [entry(neighbour, signed(neighbour)[0])]
    case("index-entry-matches", cert, {"description": "The certificate's entry in the public submission index matches it",
                                       "outcome": "valid"}, index=others + [entry(cert, body)])
    case("index-entry-misstates", cert, {"description": "The index's entry for the certificate states another event count",
                                         "outcome": "invalid", "failing": ["record_certificate.index"]},
         index=others + [entry(cert, body, events=21)])
    case("index-not-listing", cert, {"description": "An index read before the certificate was issued: not listed, a warning",
                                     "outcome": "valid", "warning": ["record_certificate.index"]}, index=others)

    # record-certificate/v0.1 (docs/RECORD_CERTIFICATE.md, Version 0.1): ruling 17's two sentences, and the index that
    # lists either version (submission-index/v0.1).
    cert01 = {**changed(contract="record-certificate/v0.1", certificate_id="urn:uuid:5e1f0c2a-0000-4000-8000-00000000c0e1"),
              "signature_meaning": SIGNATURE_MEANING, "eidas_statement": EIDAS_STATEMENT}
    case("v0.1-valid", cert01, {"description": "A record-certificate/v0.1 certificate: v0's record with ruling 17's two sentences "
                                               "word for word", "outcome": "valid"})
    case("v0.1-eidas-statement-altered", {**cert01, "eidas_statement": "This certificate is a qualified electronic signature under eIDAS."},
         {"description": "The issuer signed another eIDAS statement than ruling 17's", "outcome": "invalid",
          "failing": ["record_certificate.signature_statement"]})
    case("v0.1-signature-meaning-missing", {k: v for k, v in cert01.items() if k != "signature_meaning"},
         {"description": "A v0.1 certificate without the meaning of its signature: not record-certificate/v0.1", "outcome": "invalid",
          "failing": ["record_certificate.schema"]})
    case("v0-carrying-statements", {**cert, "signature_meaning": SIGNATURE_MEANING, "eidas_statement": EIDAS_STATEMENT},
         {"description": "A v0 certificate carrying v0.1's sentences: not record-certificate/v0", "outcome": "invalid",
          "failing": ["record_certificate.schema"]})
    body01 = signed(cert01)[0]
    case("v0.1-index-entry-matches", cert01, {"description": "A v0.1 certificate's entry in the public submission index, "
                                                            "submission-index/v0.1, which lists certificates of either version",
                                              "outcome": "valid"},
         index=others + [entry(cert, body), entry(cert01, body01)], index_contract="submission-index/v0.1")

    # record-certificate/v0.2 (Version 0.2): the tenant's key was replaced after the hour was sealed. The pseudonym stays
    # the first key's.
    second, third = key("fm-verify record certificate tenant key, second"), key("fm-verify record certificate tenant key, third")
    one, two = "2026-10-16T09:20:00.000Z", "2026-10-16T09:40:00.000Z"

    def handed(given: dict | None, last=second) -> dict:
        return {**cert01, "contract": "record-certificate/v0.2", "certificate_id": "urn:uuid:5e1f0c2a-0000-4000-8000-00000000c0e2",
                "issuer": {"name": "Provenance Ledger", "public_key": raw(last).hex(), "key_id": sha256(raw(last)).hex()},
                **({"key_handover": given} if given else {})}

    good = handed(handover([tenant, second], [one]))
    case("v0.2-one-handover", good, {"description": "A record-certificate/v0.2 certificate, listed in submission-index/v0.2: the key that "
                                                    "signed the hour's root record handed over to the issuer's", "outcome": "valid", "since": "0.6.0"},
         body_sig=signed(good, second), index=others + [entry(cert, body), entry(good, signed(good, second)[0])], index_contract="submission-index/v0.2")
    twice = handed(handover([tenant, second, third], [one, two], leaks=(two,)), last=third)
    case("v0.2-two-handovers", twice, {"description": "Two handovers, the first key reported leaked after it had signed its own",
                                       "outcome": "valid", "since": "0.6.0"}, body_sig=signed(twice, third))
    for name, description, given, fails in (
            ("v0.2-handover-missing", "A v0.2 certificate without the handover its contract requires", None, "schema"),
            ("v0.2-signed-by-the-new-key", "The handover is signed by the key it makes active, not by the one it ends",
             handover([tenant, second], [one], signers=[second]), "root_record"),
            ("v0.2-by-a-leaked-key", "The first key was reported leaked before it handed over: that does not count",
             handover([tenant, second], [one], leaks=("2026-10-16T09:19:59.000Z",)), "root_record"),
            ("v0.2-inside-the-hour", "The first key had handed over before the end of the hour it sealed",
             handover([tenant, second], ["2026-10-16T08:30:00.000Z"]), "root_record")):
        bad = handed(given)
        case(name, bad, {"description": description, "outcome": "invalid", "failing": [f"record_certificate.{fails}"], "since": "0.6.0"},
             body_sig=signed(bad, second))
    case("v0.1-carrying-a-handover", {**good, "contract": "record-certificate/v0.1"},
         {"description": "A v0.1 certificate carrying a handover: only v0.2 has one", "outcome": "invalid",
          "failing": ["record_certificate.schema"], "since": "0.6.0"}, body_sig=signed({**good, "contract": "record-certificate/v0.1"}, second))


def main() -> None:
    # Mainnet: contiguous header files cut from the sparse capture.
    sparse = read_sparse(MAIN / "headers-sparse.txt")
    for lo, hi in [(0, 19), (839990, 840009)]:
        (MAIN / f"headers-{lo}-{hi}.bin").write_bytes(b"".join(sparse[h] for h in range(lo, hi + 1)))

    # Mainnet: a real proof built from public chain data only. The "file" is
    # the single SHA-256 of block 840000's coinbase transaction (32 bytes), so
    # the proof's file hash gives the txid, and the Merkle branch leads to the
    # block's Merkle root.
    cb = json.loads((MAIN / "coinbase-840000.json").read_text(encoding="utf-8"))
    subject = bytes.fromhex(cb["tx_sha256_single"])
    digest = sha256(subject)
    assert digest[::-1].hex() == cb["txid"]
    branch = [bytes.fromhex(h)[::-1] for h in cb["merkle_branch_display"]]
    ops = merkle_ops(branch, cb["pos"])
    header = parse_header(sparse[840000])
    assert run(digest, ops) == header.merkle_root
    mainnet_proof = ots.DetachedTimestamp(SHA256, chain(digest, ops, bitcoin_attestation(840000))).serialize()
    sparse_path = "../../bitcoin/mainnet/headers-sparse.txt"
    window_path = "../../bitcoin/mainnet/headers-839990-840009.bin"
    write_case("mainnet-840000-sparse", mainnet_proof,
               {"description": "Real proof from public chain data, checked against a sparse headers file",
                "network": "mainnet", "file": "subject.bin", "headers": [sparse_path], "outcome": "valid"},
               {"subject.bin": subject})
    write_case("mainnet-840000-chain", mainnet_proof,
               {"description": "The same proof, checked against a contiguous header window starting at 839990",
                "network": "mainnet", "file": "subject.bin", "headers_chain": [{"path": window_path, "start": 839990}],
                "outcome": "valid"},
               {"subject.bin": subject})
    write_case("mainnet-840000-no-headers", mainnet_proof,
               {"description": "No header source given: the anchor cannot be checked",
                "network": "mainnet", "file": "subject.bin", "outcome": "indeterminate"},
               {"subject.bin": subject})
    write_case("mainnet-840000-wrong-file", mainnet_proof,
               {"description": "The file presented is not the one the proof covers",
                "network": "mainnet", "file": "subject.bin", "headers": [sparse_path], "outcome": "invalid",
                "failing": ["ots.subject"]},
               {"subject.bin": sha256(b"not the coinbase")})

    # Mainnet: a forged header. The proof commits to a made-up root; the
    # header file carries block 840000's header with that root swapped in,
    # which breaks its proof of work. The verifier cannot vouch for it.
    forged_ops = [append(sha256(b"forged sibling")), SHA256]
    fake_digest = sha256(b"forged subject")
    forged_commitment = run(fake_digest, forged_ops)
    raw = bytearray(sparse[840000])
    raw[36:68] = forged_commitment
    write_case("mainnet-forged-header", ots.DetachedTimestamp(SHA256, chain(fake_digest, forged_ops, bitcoin_attestation(840000))).serialize(),
               {"description": "A header at height 840000 altered to match the proof; it no longer meets its proof of work",
                "network": "mainnet", "file": "subject.bin", "headers": ["headers.txt"], "outcome": "indeterminate"},
               {"subject.bin": b"forged subject", "headers.txt": f"840000 {bytes(raw).hex()}\n".encode()})

    # Regtest: a calendar-shaped proof with a fork (one branch pending, one
    # anchored), the anchoring transaction, and the block's Merkle branch.
    REG.mkdir(parents=True, exist_ok=True)
    text = b"FundingMachine verifier fixture: an anchored document\n"
    d0 = sha256(text)
    nonce = sha256(b"fixture nonce")[:16]
    common = [append(nonce), SHA256]
    m1 = run(d0, common)
    cal = [prepend(sha256(b"calendar sibling 1")), SHA256, append(sha256(b"calendar sibling 2")), SHA256]
    tx_prefix = bytes.fromhex("0100000001") + sha256(b"prevout") + bytes.fromhex("00000000") + bytes.fromhex("00ffffffff01") + bytes(8) + bytes.fromhex("22") + bytes.fromhex("6a20")
    tx_suffix = bytes.fromhex("00000000")
    txops = [prepend(tx_prefix), append(tx_suffix), SHA256, SHA256]
    block_sibling = sha256d(b"another transaction")
    mops = merkle_ops([block_sibling, sha256d(b"a third subtree")], 0)
    anchored_ops = cal + txops + mops
    root5 = run(m1, anchored_ops)

    prev = bytes(32)
    reg_headers = []
    for height in range(0, 12):
        root = root5 if height == 5 else sha256d(b"regtest block %d" % height)
        h = mine_regtest(prev, root, 1760000000 + 600 * height)
        reg_headers.append(h)
        prev = sha256d(h)
    (REG / "headers-0-11.bin").write_bytes(b"".join(reg_headers))
    reg_chain = [{"path": "../../bitcoin/regtest/headers-0-11.bin", "start": 0}]

    def regtest_proof(height: int, cal_ops=cal, with_pending=True) -> bytes:
        anchored = chain(m1, cal_ops + txops + mops, bitcoin_attestation(height))
        fork = ots.Timestamp(m1)
        if with_pending:
            fork.entries.append(pending_attestation("https://calendar.example.org"))
        fork.entries += anchored.entries
        return ots.DetachedTimestamp(SHA256, chain(d0, common, fork.entries)).serialize()

    write_case("regtest-valid", regtest_proof(5),
               {"description": "Calendar-shaped proof with a pending branch and a branch anchored in regtest block 5",
                "network": "regtest", "file": "document.txt", "headers_chain": reg_chain, "outcome": "valid"},
               {"document.txt": text})
    write_case("regtest-tampered-file", regtest_proof(5),
               {"description": "One character of the document changed after anchoring",
                "network": "regtest", "file": "document.txt", "headers_chain": reg_chain, "outcome": "invalid",
                "failing": ["ots.subject"]},
               {"document.txt": text.replace(b"anchored", b"Anchored")})
    tampered_cal = [prepend(sha256(b"calendar sibling X")), SHA256] + cal[2:]
    write_case("regtest-tampered-proof", regtest_proof(5, cal_ops=tampered_cal),
               {"description": "One operation in the proof altered: the path no longer reaches the block's Merkle root",
                "network": "regtest", "file": "document.txt", "headers_chain": reg_chain, "outcome": "invalid",
                "failing": ["ots.bitcoin.5"]},
               {"document.txt": text})
    write_case("regtest-back-dated", regtest_proof(2),
               {"description": "The attestation's block height changed from 5 to the earlier block 2",
                "network": "regtest", "file": "document.txt", "headers_chain": reg_chain, "outcome": "invalid",
                "failing": ["ots.bitcoin.2"]},
               {"document.txt": text})
    pending_only = ots.DetachedTimestamp(SHA256, chain(d0, common, pending_attestation("https://calendar.example.org"))).serialize()
    write_case("regtest-pending-only", pending_only,
               {"description": "Only a pending attestation: not yet anchored",
                "network": "regtest", "file": "document.txt", "headers_chain": reg_chain, "outcome": "indeterminate"},
               {"document.txt": text})
    good = regtest_proof(5)
    write_case("regtest-truncated", good[:-5],
               {"description": "The proof file cut short", "network": "regtest", "file": "document.txt",
                "headers_chain": reg_chain, "outcome": "invalid", "failing": ["ots.parse"]},
               {"document.txt": text})
    write_case("regtest-trailing-bytes", good + b"\x00",
               {"description": "A byte appended after the proof ends", "network": "regtest", "file": "document.txt",
                "headers_chain": reg_chain, "outcome": "invalid", "failing": ["ots.parse"]},
               {"document.txt": text})

    tsa_fixtures.build(FIX)
    build_anchors()
    build_ledger_anchors()
    writer = chain_fixtures.build(FIX)
    build_certificates(writer)
    build_certificates(chain_fixtures.v01_chain(close=False), prefix="v01-", headers_name="certificate-v01-headers-0-5.bin", fresh=False,
                       core_only=True)
    build_record_certificates(writer)
    build_roots()
    build_merkle()
    build_acceptance()

    manifest = {}
    for p in sorted(FIX.rglob("*")):
        if p.is_file() and p.name != "SHA256SUMS":
            manifest[p.relative_to(FIX).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    (FIX / "SHA256SUMS").write_text("".join(f"{h}  {name}\n" for name, h in manifest.items()), encoding="utf-8")


if __name__ == "__main__":
    main()
