# Certificate verdicts

Verdicts on certificates the live Provenance Ledger issues, of either
contract:

* `ledger-certificate/v0` to `v0.3`: a document at its sign event (the Ledger's
  `docs/CERTIFICATE.md`);
* `record-certificate/v0`: a document's record at its head, with every hash
  link to the Bitcoin block (the Ledger's `docs/RECORD_CERTIFICATE.md`, since
  17 October 2026).

The service issues a certificate only to the tenant that asks for it, and the
Ledger session passes the first ones on. Each is verified the day it arrives,
and its verdict is committed here:

| Checked (UTC) | Contract | Certificate | Verdict |
| --- | --- | --- | --- |
| [2026-10-17 21:10](2026-10-17T2110Z) | `record-certificate/v0` | `urn:uuid:af6c889d-8204-45e8-bf9f-b4bff6279e1e`, block 971901 | valid |
| [2026-10-17 23:05](2026-10-17T2305Z) | `record-certificate/v0` | `urn:uuid:ed65828a-9107-416d-924d-1b907e29702b`, block 971906 | valid |
| [2026-10-20 00:05](2026-10-20T0005Z) | `ledger-certificate/v0` | `urn:uuid:4a16630e-1cc4-43fd-932e-96a890e26f6d`, not yet in an hourly root | valid |
| [2026-10-20 12:46](2026-10-20T1246Z) | `ledger-certificate/v0` | `urn:uuid:3b86bed8-d609-4879-881a-23271bcb77a2`, not yet in an hourly root | valid |
| [2026-10-20 16:00:39](2026-10-20T160039Z) | `ledger-certificate/v0` | `urn:uuid:e1893278-ef09-4ab0-868d-fed0b27007cf`, not yet in an hourly root | valid |
| [2026-10-20 16:00:40](2026-10-20T160040Z) | `ledger-certificate/v0` | `urn:uuid:b5ddce1f-60f2-4ad7-830e-991a9d139785`, not yet in an hourly root | valid |
| [2026-10-20 16:00:50](2026-10-20T160050Z) | `ledger-certificate/v0` | `urn:uuid:f589850d-8cea-4ff0-90ed-23632b450c15`, not yet in an hourly root | valid |
| [2026-12-25 03:02](2026-12-25T0302Z) | `ledger-certificate/v0.1` | `urn:uuid:f60cfa60-a6f9-4e97-9e3e-1bacf0db980d`, block 981490 | valid |
| [2026-12-25 22:27](2026-12-25T2227Z) | `ledger-certificate/v0.3` | `urn:uuid:4bc1c885-01d8-4d97-986d-22ab40bf8fee`, signed across a key change, waiting for Bitcoin | valid |
| [2026-12-26 15:46:44](2026-12-26T154644Z) | `ledger-certificate/v0.2` | `urn:uuid:20bf9bf1-5aed-4d5d-a64e-b8cd26d42085`, signed with a passkey, not yet in an hourly root | valid |
| [2026-12-26 15:46:45](2026-12-26T154645Z) | `ledger-certificate/v0.2` | `urn:uuid:c20352bb-973a-4815-90c8-b1837610d826`, given with events that hold a withheld id | indeterminate |
| [2026-12-26 17:16:07](2026-12-26T171607Z) | `ledger-certificate/v0.2` | `urn:uuid:fd7ca152-286d-409e-8dc6-79783945b570`, the passkey's document again, anchored, waiting for Bitcoin | valid |
| [2026-12-26 17:16:08](2026-12-26T171608Z) | `ledger-certificate/v0.2` | `urn:uuid:1b6bf926-7ef7-4633-9b8d-358271e93bc0`, the withheld id's document again, anchored, waiting for Bitcoin | indeterminate |

Each verdict is a directory named by the UTC time it was checked (to the
minute, or to the second where two verdicts share a minute), holding:

* `verdict.txt`: the verdict as `fm-verify certificate` or
  `fm-verify record-certificate` prints it, every step reported on its own;
* `headers.txt`: the Bitcoin block headers it relied on, when the
  certificate's root is anchored;
* `certificate.sha256`: the SHA-256 of the certificate as received, JSON or
  PDF. The certificate itself is committed only if its holder agrees, since
  it names a tenant's document by its identifiers. The two record
  certificates of 17 October are published, as the first public examples,
  by the demo tenant's holder's decision of 19 October 2026. The
  certificate of 25 December, 03:02, is a test company's, published with its
  document and events; the one of 22:27 and the four of
  26 December belong to test tenants;
* `README.md`: where the certificate came from, what the verdict relied on,
  what it does not establish, and how to reproduce it.

## Reproduce

A `ledger-certificate/v0`:

```sh
python tools/fetch_headers.py certificate.pdf headers.txt   # the heights its anchor proof names, from two explorers
fm-verify certificate certificate.pdf --headers headers.txt --roots /etc/ssl/certs/ca-certificates.crt \
    [--file the-exported-document] [--events events.json]
```

A `record-certificate/v0` (`certificate.json` and `certificate.sig`, or the
PDF that carries both):

```sh
python tools/fetch_headers.py certificate.json headers.txt
curl -s https://fundingmachine-ledger.vercel.app/api/submission-index > index.json
fm-verify record-certificate certificate.json --headers headers.txt --roots /etc/ssl/certs/ca-certificates.crt \
    [--index index.json] [--events events.json]
```

* The record certificate carries its block's header itself. The headers
  fetched are the reader's own source for the block at that height, which
  the verdict requires.
* `--index` checks the certificate's entry in the Ledger's public submission
  index (`submission-index/v0`).

* `--file` runs step 3: the exported document's SHA-256 against the one the
  certificate states.
* `--events` runs step 7: the chain up to the sign event, and the authorship
  map recomputed from it.
* Without them, those steps are reported as not run, with the reason.
* A certificate with no hourly root yet, or with a root not yet anchored,
  says so in steps 4 to 6. Issuing it again later gives a new certificate
  with the proofs.
