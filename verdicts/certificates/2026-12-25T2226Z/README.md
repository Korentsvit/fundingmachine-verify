# Ledger certificate, 25 December 2026, 22:26 UTC

The first `ledger-certificate/v0.3` the live Provenance Ledger issued: the
tenant's signing key was replaced between the hour that holds the signature
and the certificate.

**Verdict: valid. Eleven checks passed, one is information (the key change),
and three were not made.**

| What was checked | Result |
| --- | --- |
| The issuer signed the certificate | yes, with the new key (`did:key:z6MkhqUw...`) |
| The signature is in the hour's root | leaf 4 of 6, in the hour from 21:00 UTC |
| Who signed that root | the earlier key (`did:key:z6MkqdQt...`), which signed the new one in at 2026-12-25T22:15:20.797Z |
| The hour's root is anchored | leaf 0 of 4 |
| DigiCert and Sectigo time stamps | both hold; DigiCert's time is 2026-12-25T22:08:22Z, before the key change |

Not made:

* **Bitcoin.** The certificate was issued seven minutes after its anchor, so
  its own copy of the proof still waits for a block. A certificate is never
  changed after it is issued.
* **The document and its events** were not given.

## Source

* **The certificate.** `urn:uuid:4bc1c885-01d8-4d97-986d-22ab40bf8fee`, issued
  2026-12-25T22:15:21.463Z to `synthetic-key-change`, a test tenant that
  belongs to nobody. The document was written by the Ledger's own live check.
* **Where it came from.** The Ledger conformance session exported it from the
  live service and agreed that it may be published.
  [`certificate.sha256`](certificate.sha256) is the hash the Ledger printed.

## What the verdict relied on

* **The time-stamping roots** in the system's trust bundle: DigiCert Trusted
  Root G4 and USERTrust RSA Certification Authority. Revocation was not
  checked; no revocation lists were given.
* **The keys.** That the earlier key was in nobody else's hands when it
  signed the new one in is that key's own word. Whether both keys are the
  Ledger's, only the Ledger can say: the page asks it when the reader presses
  the button, and the daily live test does so.

## Reproduce

```sh
fm-verify certificate certificate.json --roots /etc/ssl/certs/ca-certificates.crt
```
