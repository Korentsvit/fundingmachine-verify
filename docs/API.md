# Library entry point

```python
from fmverify.api import verify, verify_json

answer = verify(request)          # dict in, dict out
text = verify_json(request_text)  # JSON text in, JSON text out
```

`verify` reads nothing from disk and opens no network connection: every
input is in the request, binary data as base64, certificates as PEM text. It
never raises for a malformed request; the answer then carries `error`.
A hosted page can call it server-side, or in the browser under Pyodide (the
package is pure Python apart from `cryptography`, which Pyodide ships). CI
runs `tools/pyodide/check.mjs`, which loads the package into Pyodide 0.27.7
(Python 3.12, cryptography 42.0.5, the oldest version the package accepts)
and checks fifteen fixture requests: among them a certificate with its HTML
page, two certificates passed as the PDF received, three record certificates
(JSON with its signature, the PDF, one changed after signing) and two anchors
directories (`ledger-anchor-set`). The same CI job runs
three of them in Chrome, served from one origin under the hosted page's
Content Security Policy (`tools/pyodide/policy/check.mjs`; what the page
must do is in [HOSTED_PAGE.md](HOSTED_PAGE.md)). The command line remains
the proof.

## Request

Common fields:

| Field | Meaning |
| --- | --- |
| `api` | `fm-verify/0` (optional; any other value is refused) |
| `kind` | `ots`, `rfc3161`, `merkle`, `anchors`, `ledger-anchor`, `ledger-anchor-set`, `certificate`, `record-certificate`, `chain` or `ledger-acceptance` |
| `label` | the subject's name, shown in the verdict (optional) |
| `network` | `mainnet` (default) or `regtest` |
| `headers` | block headers: `{"kind": "chain", "data": <base64 of 80-byte headers>, "start": 0, "name": ...}` or `{"kind": "sparse", "text": "HEIGHT HEX lines or JSON", "name": ...}` |
| `min_work_bits` | floor for headers checked alone (default 70 on mainnet) |
| `roots`, `chain` | PEM certificates: roots you trust, and intermediates not in a token |
| `crls` | PEM certificate revocation lists you hold, checked along the trusted path |
| `render` | `html` adds `html` to the answer: the verdict as a self-contained page (for a certificate, with its authorship map and evidence coverage), styled by one `<style>` element whose Content Security Policy source is `fmverify.report.CSP_STYLE_HASH` |

`explorer` is refused: this entry point makes no network call. A page that
fetches headers from an explorer passes them as sparse headers and names
their origin in `name`, so the verdict's reliance says where they came from.

By kind:

| Kind | Fields |
| --- | --- |
| `ots` | `proof` (base64 `.ots`); `file` (base64) or `digest` (hex), optional |
| `rfc3161` | `token` (base64 `.tsr` or token); `file` or `digest` with `digest_alg` (default `sha256`), optional |
| `merkle` | `proof` (the JSON object of `docs/INPUTS.md`); `leaf` (base64) unless the proof carries `leaf` (hex); `root` (hex), optional; `tree_size`, optional: the size held with that root, without which the leaf's position is reported as the proof states it |
| `anchors` | `batch` (the parsed `batch.json`); `anchor_files` (file name to base64); `files` (listed path to base64 of a file the reader holds), optional |
| `ledger-anchor` | `files`: one Provenance Ledger anchor directory as file name to base64 (`manifest.json`, `root.preimage`, `root.preimage.ots`, `root.preimage.<authority>.tsr`); no checkout comparison, which needs a disk |
| `ledger-anchor-set` | `files`: a whole Provenance Ledger anchors directory as path to base64, each path relative to it (`index.jsonl`, `YYYY/MM/DD/HHMMSSZ/manifest.json`, `YYYY/MM/DD/HHMMSSZ/root.preimage.ots`, ...); every anchor and the index are verified, as `fm-verify anchors DIR --all` does, and only `index.jsonl` and each anchor's `manifest.json` and `root.preimage*` files are read |
| `certificate` | `certificate` (the certificate's JSON object), or `certificate_file` (base64 of the file as received, JSON or PDF, read by this verifier's own PDF reader, so a page reaches the verdict the command line reaches for the same file); `file` (base64 of the exported document), optional; `events` (the document's ledger-event/v0 or v0.1 events), optional, for step 7; `authorship_file` (base64 of the full `authorship-map/v0`), optional. A PDF's own `authorship.json` and `application.txt` are read when neither `authorship_file` nor `file` is given in their place; the text is taken only when it is the certified document. The check `certificate.authorship_text`, when it passes, gives in `data.parts` where each origin starts and ends in the document, in Unicode code points |
| `record-certificate` | `certificate_file` (base64 of `certificate.json`, or of the PDF form, which carries `certificate.json` and `certificate.sig`); `signature` (base64 of `certificate.sig`), with the JSON; `events`, optional: the record's own statements checked against the chain; `index`, optional: the public submission index (`submission-index/v0`, v0.1 or v0.2, as `GET /api/submission-index` answers) or a list of its entries, to check the certificate's entry there |
| `chain` | `events` (a list of ledger-event/v0, v0.1 or v0.2 events); `disclosure` (`{"doc_key_hex", "steps": [{"seq", "content_text"}]}`), optional: replays the chain and checks every keyed hash; the text is never echoed |
| `ledger-acceptance` | `proof` (what `GET /api/acceptance?event_hash=` answered the tenant: the event's time, the hour's `ledger-acceptance/v0` record, the event's leaf index and audit path, and the record's place under the anchored root); `key` (the tenant's did:key, or its raw public key in hex), without which the record's signature is not checked; `root_record` (the hour's `ledger-root/v0` record), optional; `hour` (what `GET /api/anchors?hour=` answers for that hour), optional, for the anchored root's RFC 3161 tokens and OpenTimestamps proof |

### Which headers to fetch

`fmverify.api.bitcoin_heights(proofs)` takes a list of OpenTimestamps proofs
(base64) and answers `{"heights": [...]}`, the Bitcoin block heights they
name, or `{"error": ...}` naming a proof it could not read. A page fetches
those headers and no others (the anchors page, [HOSTED_PAGE.md](HOSTED_PAGE.md)
section 11).

## Answer

The verdict, as the command line's `--json` prints it, described by the JSON
Schema [docs/verdict.schema.json](verdict.schema.json): `kind`, `subject`,
`outcome` (`valid`, `invalid`, `indeterminate`), `statement`, `checks` (each
with `id`, `status`, `summary`, `reasons`, `relies_on`, `required`, `data`),
`relies_on`, `does_not_establish`, `checked_at`, `tool`.

A malformed request: `{"api": "fm-verify/0", "error": "...", "tool": {...}}`.
