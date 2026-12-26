# Inputs the verifier reads

The Provenance Ledger session owns the format of what it publishes under
`anchors/` and in `docs/CERTIFICATE.md`. This file describes what the
verifier reads today, and a proposal for anchor batches that the verifier
will reconcile with the Ledger session's format once it is published. Where
they differ, the Ledger session's format wins and the verifier adapts.

## OpenTimestamps proofs

The detached `.ots` format of the OpenTimestamps client, major version 1:
the magic header, the file hash operation (`sha256`, `sha1`, `ripemd160` or
`keccak256`) and digest, then the tree of operations and attestations.
Bitcoin attestations are checked; pending attestations are reported as not
yet anchored (the verifier never contacts a calendar); Litecoin and unknown
attestations are reported and not relied on.

## Block headers

* Contiguous: 80-byte headers back to back, the first at a height the caller
  states (`FILE@START`, default 0).
* Sparse, text: one `HEIGHT HEX` per line, `#` starts a comment.
* Sparse, JSON: `{"network": "bitcoin-mainnet", "headers": [{"height": 840000, "hex": "..."}]}`
  or `{"840000": "..."}`.

## Merkle inclusion proofs (JSON)

RFC 9162, recommended:

```json
{"scheme": "rfc9162-sha256", "leaf_index": 2, "tree_size": 3,
 "path": ["<hex, sibling nearest the leaf first>"], "root": "<hex>"}
```

The leaf is the leaf data before leaf hashing; the leaf hash is
SHA-256(0x00 || leaf) and a node is SHA-256(0x01 || left || right).
`leaf_index` and `tree_size` are the proof's own statements: a path of the
same shape verifies under another size (leaf 5 of 7 and of 8), so the
position is reported as shown only when the size held with the root is
given too (`--tree-size`, or `tree_size` in the API).

Explicit path, accepted with a warning:

```json
{"scheme": "explicit-sha256", "leaf_prefix": "", "node_prefix": "",
 "steps": [{"side": "left", "hash": "<hex>"}], "root": "<hex>"}
```

## The Provenance Ledger's formats

Published by the Provenance Ledger session on 16 October 2026 in
fundingmachine-ledger, and read by this verifier from those documents:

* `ledger-certificate/v0` and its addition v0.1 (`docs/CERTIFICATE.md`,
  Version 0.1, on the Ledger's main from 19 October 2026): `fm-verify
  certificate`, all seven steps (step 7 with `--events`), JSON or PDF form.
  For v0.1, `certificate.meaning` checks the signature's meaning and the
  printed name's keyed hash, and step 7 compares both with the sign event.
  The printed name itself needs the document key, which the verifier does
  not hold. Its addition v0.2 (`docs/CERTIFICATE.md`, Version 0.2, read from
  the Ledger's pull request 128 on 1 November 2026) carries ruling 17's two
  sentences, `signature_meaning` and `eidas_statement`, checked word for word
  by `certificate.signature_statement`, which also fails a v0 or v0.1
  certificate carrying them; its signed block carries the meaning and the
  name hash together or not at all. Its addition v0.3 (Version 0.3, read from
  the Ledger's pull request 162 on 25 December 2026) is v0.2 for a tenant whose
  signing key was replaced after the hour was sealed: `key_handover` holds the
  key that signed the root and the signed `ledger-key-event/v0` statements that
  lead from it to the issuer's key (`docs/KEYS.md`, Rotating a tenant key).
  `certificate.root_record` follows them, and `certificate.key_handover` names
  the earlier keys. The time in a statement is its signer's own word, so
  whether an earlier key was in other hands is for the ledger to say.
* `authorship-map/v0` (`docs/AUTHORSHIP_MAP.md`), beside a certificate:
  `--authorship FILE`, or `authorship.json` in the certificate's PDF. Its
  SHA-256 in RFC 8785 form must be the certificate's `map_sha256`
  (`certificate.authorship_file`). Its parts are laid over the certified text
  by that document's rule for text/plain exports
  (`certificate.authorship_text`): only for a certificate whose sessions all
  name `capture-writer`, `capture-word` or `capture-gdocs`. Where they do not
  fit, no origin is given for any of the text, and the certificate stands.
* `record-certificate/v0` and its addition v0.1 (`docs/RECORD_CERTIFICATE.md`,
  Version 0.1, from the same pull request): `fm-verify record-certificate`.
  v0.1 carries the same two sentences, checked by
  `record_certificate.signature_statement`; the public submission index is
  read as `submission-index/v0`, v0.1 or v0.2. Its addition v0.2 (Version 0.2,
  25 December 2026) carries the same `key_handover`, followed by
  `record_certificate.root_record`.
* `ledger-event/v0` (`docs/EVENT_CONTRACT.md`): `fm-verify chain`, every chain
  rule in the contract's order with its code. Its addition `ledger-event/v0.1`
  (proposed 16 October 2026 on the Ledger's branch, not yet on its main) is
  read too: `capture.resync` with `resync_not_first` and `document_empty`, a
  paste of `unknown` source, a `sign` with `meaning` and `signer_name_hash`,
  and the reserved actor `person:unattributed`, which never signs. Its
  addition `ledger-event/v0.2` (Version 0.2, on the Ledger's main since
  25 December 2026, `4571580c`) adds `change_reason`, a code and the keyed hash
  of an explanation: a v0.2 event that changes the text or its evidence after
  a `sign` event must carry one (`change_reason_missing`). Its addition
  `ledger-event/v0.3` (Version 0.3 and Authentication at signing, read on
  26 December 2026 from the Ledger's pull request 190) has a `sign` event state
  its `meaning` and, in `authn`, what the signer executed to sign
  (`signing_components_missing`). A passkey's signature is checked: its
  challenge must be this event's own hash, it must belong to the site the
  browser names or to a domain above it, and its ECDSA P-256 signature must
  verify (`signing_evidence_invalid`). `authn` null means nothing was recorded. Any other component is reported as the
  capture client's word (`certificate.signing`). A chain
  may mix versions; each event is checked against its own. An event naming
  another version stops the check, indeterminate. So does an event served with
  the actor's id withheld (the Ledger's `docs/EVENT_STORE.md`, Withholding,
  same pull request): the hash given for it must link and be signed, but what
  is shown of it cannot be tied to that hash, so the chain is neither passed
  nor called altered (`withheld`). With `--disclosure`, the
  journal's resync texts, quotations, declaration and signer's name are
  checked against their hashes as well.
* Acceptance records (`ledger-acceptance/v0`, `docs/ANCHORING.md`,
  "Acceptance records", on the Ledger's main from 20 October 2026):
  `fm-verify acceptance PROOF --key DID` reads what
  `GET /api/acceptance?event_hash=` answers the tenant: `event_hash`,
  `received_at` (UTC with microseconds and `Z`), the hour's `record`,
  `leaf_index` and `audit_path` under its `accepted_root`, and `anchor`
  (`root`, `size`, `leaf_index`, `audit_path`: the record's place under the
  hour's anchored root), or `null` where the hour is not anchored yet. The
  leaf is `SHA-256(0x00 || event_hash || received_at)`, the record's hash in
  the anchored tree `SHA-256(JCS(record))`. `--root-record` takes the hour's
  `ledger-root/v0` record, or a ledger certificate of the hour that carries
  it; `--hour` takes what `GET /api/anchors?hour=` answers, whose RFC 3161
  tokens and OpenTimestamps proof are checked over the anchored root, and
  each token's time against the acceptance time.
* Artefact anchoring (`docs/ANCHORING.md`): `fm-verify anchors DIR` reads an
  anchor directory (`manifest.json`, `root.preimage`, `root.preimage.ots`,
  `root.preimage.<authority>.tsr`). Leaves are the RFC 8785 JSON of each
  descriptor `{kind, path, ref, repo, sha256}`, sorted in UTF-16 code unit
  order; the anchored digest is the SHA-256 of `root.preimage`. A manifest
  declaring `anchor-manifest/v0` is checked against that schema field by
  field (written out in `ledger_anchors.v0_problems`; the tests compare it
  with the Ledger's `schemas/anchor-manifest-v0.schema.json` on every
  mutation): the leaves in the order listed, each `leaf_hash`, `size` and
  `root`; `root.preimage` as the root node; the leaves' documented order (a
  warning if not); the genTime, serial and policy it states for each token,
  against the token; the sources it could not read (a warning); and its
  `previous` link. Another contract is not read (indeterminate); a manifest
  with no contract has its descriptors found by their documented shape.
  `--all` on an anchors directory also checks `index.jsonl`: every line names
  an anchor here with its time, root and size, times increase, each manifest
  links to the line before, and every anchor directory is listed.
  `--repo OWNER/NAME=PATH` compares a checkout: files by hash, and log
  entries by the hash of every run of up to 40 consecutive lines of the log
  (an entry is "its line or lines"). A fragment no longer in the checkout is
  looked for in `docs/DECISIONS_LOG.md` as fundingmachine-core's daily
  assembly leaves it: its rows appended, with the pull request number written
  over "this pull request". Only an exact SHA-256 match counts, and the
  verdict names the lines. `--repo OWNER/NAME@TAG=PATH` compares the
  descriptors read at a tag (release manifests in the tagged tree) with a
  checkout of that tag, for example one made with
  `git worktree add ../core-R1 R1`; a release asset (`release-asset:NAME`) is
  looked for by name in the same directory. A descriptor path that is
  absolute or climbs out of the checkout is not read.

## Anchor batches (`fm-verify anchors`)

The verifier's own batch format, written before the Ledger session
published its layout, and kept for the verifier's fixtures and for anyone
anchoring a set of files themselves. Where the Ledger's layout differs, the
Ledger's governs for FundingMachine's anchors.

```
anchors/<batch>/
  batch.json        the leaves, the tree, the root
  root.ots          an OpenTimestamps proof whose digest is the root itself
  root.<tsa>.tsr    one RFC 3161 response per authority, whose message imprint is the root itself (SHA-256)
```

`batch.json`:

```json
{"format": "fm-anchor-batch/0",
 "tree": "rfc9162-sha256",
 "leaf_encoding": "sha256-path-v0",
 "leaves": [{"path": "docs/STANDING_RULINGS.md", "sha256": "<hex>"}],
 "root": "<hex>",
 "ots": ["root.ots"],
 "rfc3161": ["root.<tsa>.tsr"]}
```

* `sha256-path-v0`: each leaf is the UTF-8 bytes of
  `<sha256 hex of the file> <space> <repository-relative path>`, so a leaf
  binds both the content and the name, and the RFC 9162 tree binds the
  order. `sha256-v0` (the 32-byte digest alone) is accepted with a warning:
  it binds content, not names.
* Paths are plain repository-relative POSIX paths: no leading `/`, no `..`,
  no backslash, none listed twice.
* `ots` and `rfc3161` name the anchor files; when absent, every `*.ots` and
  `*.tsr` in the directory is read.

For any listed file the verifier then shows: its digest is a leaf at a
stated index of a tree of stated size; that tree's root existed no later
than a Bitcoin block; and each authority signed a time for the same root.
`fm-verify anchors BATCH --emit-proof PATH` prints the inclusion proof for
one file, which `fm-verify merkle` checks on its own.

Comparing with a checkout (`--repo-root`): files that match pass; files that
changed since anchoring are a warning (a decision fragment or a rulings file
can change, or be removed, after its batch), or a failure with
`--strict-files`. A file a reader holds and names (`--file`) must match.
