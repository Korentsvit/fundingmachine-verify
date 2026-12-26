# Certificate over a record with a withheld id, now under an anchored hour, 26 December 2026

The same document and sign event as
[the first one with a withheld id](../2026-12-26T154645Z), certified again
after its hour was sealed.

**Verdict: could not be fully checked.** The certificate's signature, its
hourly root, the anchor and both time-stamping authorities hold. The hash of
event 5 cannot be computed again, because the Ledger withholds a person's id
in it, so what is shown of that event rests on the Ledger's word.

Without the events, the same certificate is valid: nothing withheld is in it.
Its proof still names no Bitcoin block, only three calendars that promise one.

## Source

* **The certificate.** `urn:uuid:1b6bf926-7ef7-4633-9b8d-358271e93bc0`, issued
  2026-12-26 at 17:09 UTC to `synthetic-rules`, a test tenant that belongs to
  nobody.
* **Where it came from.** The Ledger conformance session exported it with its
  events from the live service, to be published here. Everything in it is made
  up, the withheld id too. `certificate.sha256` was computed here, over the
  files as received; the certificate's hash is the one that session gave.

## Reproduce

```sh
fm-verify certificate certificate.json --events events.json --roots /etc/ssl/certs/ca-certificates.crt
```
