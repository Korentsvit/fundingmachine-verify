# Certificate signed with a passkey, now under an anchored hour, 26 December 2026

The same document and sign event as
[the first one signed with a passkey](../2026-12-26T154644Z), certified again
after its hour was sealed.

**Verdict: valid.** Beyond what the first verdict checked, the sign event is
under the hourly root the issuer signed for 15:00 to 16:00 UTC, that root is
under a published anchor, and DigiCert and Sectigo each signed the anchor with
the time they saw it. So the time no longer rests on the issuer alone.

Not made: Bitcoin. The certificate's proof still names no block, only three
calendars that promise one. The exported file was not given.

## Source

* **The certificate.** `urn:uuid:fd7ca152-286d-409e-8dc6-79783945b570`, issued
  2026-12-26 at 17:09 UTC to `synthetic-rules`, a test tenant that belongs to
  nobody. The passkey is a test key made by the Ledger's live check, and
  `https://live-check.example` is no real site.
* **Where it came from.** The Ledger conformance session exported it with its
  events from the live service, to be published here. Everything in it is made
  up. `certificate.sha256` was computed here, over the files as received; the
  certificate's hash is the one that session gave.

## Reproduce

```sh
fm-verify certificate certificate.json --events events.json --roots /etc/ssl/certs/ca-certificates.crt
```
