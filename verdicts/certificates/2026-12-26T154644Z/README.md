# Ledger certificate signed with a passkey, 26 December 2026

The first certificate the live Provenance Ledger issued whose sign event a
passkey signed (`ledger-event/v0.3`).

**Verdict: valid.** The passkey's own signature covers this very sign event
and holds. It does not show which person holds the passkey.

Not made: the hourly root, its anchor and Bitcoin. The certificate was issued
in the hour it was signed, so nothing outside the issuer fixes its time yet.
The exported file was not given.

## Source

* **The certificate.** `urn:uuid:20bf9bf1-5aed-4d5d-a64e-b8cd26d42085`, issued
  2026-12-26 at 15:43 UTC to `synthetic-rules`, a test tenant that belongs to
  nobody. The passkey is a test key made by the Ledger's live check, and
  `https://live-check.example` is no real site.
* **Where it came from.** The Ledger conformance session exported it with its
  events from the live service, to be published here. Everything in it is made
  up. `certificate.sha256` was computed here, over the files as received.

## Reproduce

```sh
fm-verify certificate certificate.json --events events.json
```
