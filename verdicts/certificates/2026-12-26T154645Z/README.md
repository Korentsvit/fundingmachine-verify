# Ledger certificate over a record with a withheld id, 26 December 2026

The first certificate given with events the live Provenance Ledger serves
with a person's id withheld: event 5 says `withheld:1` in its place.

**Verdict: could not be fully checked.** The certificate's own signature holds
and the 7 events link up to its sign event. The hash of event 5 cannot be
computed again without the id, so what is shown of it rests on the Ledger's
word. The verifier says so, and calls it neither valid nor altered.

Without the events, the same certificate is valid: nothing withheld is in it.

## Source

* **The certificate.** `urn:uuid:c20352bb-973a-4815-90c8-b1837610d826`, issued
  2026-12-26 at 15:43 UTC to `synthetic-rules`, a test tenant that belongs to
  nobody. Its record goes on for two events after the signature.
* **Where it came from.** The Ledger conformance session exported it with its
  events from the live service, to be published here. Everything in it is made
  up, the withheld id too. `certificate.sha256` was computed here, over the
  files as received.

## Reproduce

```sh
fm-verify certificate certificate.json --events events.json
```
