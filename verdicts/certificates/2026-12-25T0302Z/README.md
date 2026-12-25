# Ledger certificate, 25 December 2026, 03:02 UTC

A `ledger-certificate/v0.1` the live Provenance Ledger issued for a document
signed on its Certify page, with the document, its events and every link to
Bitcoin.

**Verdict: valid. All 15 checks passed, and none was left out.**

| What was checked | Result |
| --- | --- |
| The document presented is the one certified | the same SHA-256 (`08accba8...`) |
| The issuer signed the certificate | yes |
| The signature is in the hour's root | event 13, counted from 0, of the 57 in the hour from 23:00 UTC on 24 December |
| DigiCert and Sectigo time stamps | both hold; DigiCert's time is 2026-12-25T00:03:24Z |
| Bitcoin | block 981490, whose header gives 2026-12-25T00:29:28Z |
| The document's 14 events and its authorship figures | recomputed, the same |

## Source

* **The certificate.** `urn:uuid:f60cfa60-a6f9-4e97-9e3e-1bacf0db980d`, valid
  from 2026-12-25T02:55:39.432Z. The document and the company
  (`synthetic-test-company`) are test material and describe no real company.
* **Where it came from.** The Ledger session fetched it with
  [this run](https://github.com/Korentsvit/fundingmachine-core/actions/runs/51712937442)
  and agreed that it may be published.
* **Files.** `certificate.json`, `document.txt` and `events.json`, as
  received; [`certificate.sha256`](certificate.sha256) gives their SHA-256.

## What the verdict relied on

* **The block header:** [`headers.txt`](headers.txt), the same from
  mempool.space and blockstream.info
  ([run](https://github.com/Korentsvit/fundingmachine-verify/actions/runs/51713285902)).
* **The time-stamping roots** in the system's trust bundle: DigiCert Trusted
  Root G4 and USERTrust RSA Certification Authority. Revocation was not
  checked; no revocation lists were given.
* **The issuer's key.** The certificate names it; nothing outside the
  certificate vouches that it is the tenant's.

The page at verify.fundingmachine.ai gives the same verdict on the same three
files, with every check passed, and asks the explorers itself
([run](https://github.com/Korentsvit/fundingmachine-verify/actions/runs/51713288103)).
The same check runs every day.

## What the verdict does not establish

* Who wrote the document, or that it was written without AI assistance
  elsewhere.
* That the document's content is true or original.

## Reproduce

Drop the three files on [verify.fundingmachine.ai](https://verify.fundingmachine.ai/#certificate), or in this
directory:

```sh
fm-verify certificate certificate.json --file document.txt --events events.json \
    --headers headers.txt --roots /etc/ssl/certs/ca-certificates.crt
```
