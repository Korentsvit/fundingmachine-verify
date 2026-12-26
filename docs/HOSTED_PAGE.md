# The hosted verifier page

Specification `hosted-page/0` for verify.fundingmachine.ai, written by the
Verifier session for the website side to build. Its purpose is that the page
shows what `fm-verify` shows for the same inputs and says what that verdict
rests on. The command line remains the proof; the page is a convenience
(`docs/decisions.d/2026-10-16-verify-report.md`).

"Must" and "must not" are requirements. Everything else is advice.

## 1. Where the verifying happens

1. The page runs this repository's library entry point (`fmverify.api.verify`,
   [API.md](API.md)) in the reader's browser under Pyodide. No server verifies
   anything, and the page has no "verify on our server" mode.
2. Nothing the reader gives leaves the browser tab: not the file, its hash or
   the verdict. Inputs are not written to local storage, IndexedDB or cookies,
   and a reload forgets them.
3. The page has no analytics, error reporting, tracking or third-party embed,
   and keeps no record of what was verified.
4. The page passes each file as the bytes the reader picked. It does not take
   `certificate.json` out of a PDF itself, re-encode JSON or change line
   endings. A certificate goes in as `certificate_file`, so this verifier's
   reader decides what the PDF holds: two readers can take different
   certificates from one damaged file (V-28 in [PLAN.md](PLAN.md)).

## 2. What it loads

Everything comes from the page's own origin. No script, stylesheet, font or
image is loaded from anywhere else. The pages share one look, `page/look.css`,
which the build writes into each page's own inline style. It follows
FundingMachine's brand and is light only.

| Files | Source | Pinned by |
| --- | --- | --- |
| The page's own HTML, scripts and styles | the website side | its build |
| Pyodide: `pyodide.mjs`, `pyodide.asm.js`, `pyodide.asm.wasm`, `python_stdlib.zip`, `pyodide-lock.json` | the `pyodide` npm package of the pinned version | the page's npm lock file |
| `cryptography` and what it depends on (for Pyodide 0.27.7: cffi, openssl, pycparser, six) | Pyodide's distribution for that version | the SHA-256 values in `pyodide-lock.json`; `tools/pyodide/policy/fetch_packages.py` keeps no other file |
| The fm-verify wheel | the wheel published with a tagged release of this repository, built there by `tools/build_release.py` | its SHA-256, which anyone can rebuild; the anchors page's build pins it (section 11.7) |
| `mona-sans.woff2`, its licence, and `icon.svg` | Mona Sans (SIL Open Font License 1.1); the icon is this repository's | this repository, `page/` |
| `NOTICE`, and the licence texts it names that a package does not carry (Pyodide's, CPython's and OpenSSL's) | each project's own repository, at the version served | the SHA-256 values in `tools/build_page.py` (section 11.3) |

* The tested combination is Pyodide 0.27.7 (Python 3.12) with cryptography
  42.0.5, the oldest version the package accepts. Before another version of
  either ships, the page's CI must pass section 8 with it.
* Next to every verdict the page shows fm-verify's version and tag, the
  wheel's SHA-256 and the Pyodide version, and links to how the wheel is
  rebuilt (README, "Independence"). A reader who does not trust the
  host can compare that hash with a build of their own, or use the command
  line.
* The page pins a tagged release. v0.1.0 (18 October 2026) predates the
  anchors page and lacks what it imports, so the first release the anchors
  page can pin is v0.2.0 (section 11.7).

Loading takes three calls: `loadPyodide({indexURL})` with the page's own
path, `loadPackage(["cryptography"])` (resolved through the lock file, from
the same origin), and `unpackArchive(wheelBytes, "wheel")`. No micropip and
no package index. `tools/pyodide/policy/app.mjs` shows the sequence.

## 3. Content Security Policy

The page must send this policy as an HTTP header on every response (a meta
tag cannot set `frame-ancestors`):

```
default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' https://mempool.space https://blockstream.info; style-src 'self' STYLE_HASH; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
```

* `STYLE_HASH` is `fmverify.report.CSP_STYLE_HASH` of the shipped version,
  the hash of the HTML report's one `<style>` element. The report has no other
  style, no script and no external resource (`tests/test_report.py`).
* There is no `'unsafe-eval'` and no `'unsafe-inline'`. The verifier, Pyodide
  0.27.7 and cryptography 42.0.5 run without them.
  * `tools/pyodide/policy/check.mjs` was run on 16 October 2026 in Chromium
    141.0.7390.37. It found no violation and the outcomes the fixtures
    expect, and the report frame rendered with its styles.
  * Built from the code before the report's bar became SVG, the same check
    fails on the report's inline styles.
  * CI's `pyodide` job runs the check in Chrome on every change.
* The page's own styles are files from its origin. If the page needs any
  other source, that is a change to this specification, made here first.
* The page must also send `Referrer-Policy: no-referrer` and
  `X-Content-Type-Options: nosniff`, and a `Permissions-Policy` that denies
  camera, microphone, geolocation and payment.

## 4. Inputs

| The reader gives | Request field |
| --- | --- |
| The certificate, PDF or JSON, as received | `certificate_file` (base64) |
| The document the certificate covers (optional) | `file` |
| The document's events, if the tenant gave them (optional) | `events` |
| Bitcoin block headers (section 5) | `headers` |
| Roots for the time-stamping authorities (section 6) | `roots` |
| Revocation lists the reader holds (optional) | `crls` |

The page always asks for `render: "html"`.

The page may also offer one OpenTimestamps proof with its file
(`kind: ots`), one RFC 3161 token with its file (`kind: rfc3161`), and an
event chain (`kind: chain`), optionally with a disclosure. The page never
shows text from a disclosure, and the verdict never repeats it.

Not in `hosted-page/0`:

* Provenance Ledger anchors (`kind: ledger-anchor`, or "when did this file
  exist"). None is published yet. Also, the conformance kind `ledger-anchors`
  includes checkout comparisons and whole-tree searches the entry point
  cannot take. They come in a later version. (Since 17 October 2026 they are
  published; `hosted-page/1` adds a page for them, section 11.)
* Fetching a certificate from a URL.

The page must refuse a file over 64 MiB before reading it, with a message
rather than a verdict. That matches the verifier's own bound on a PDF's
decoded content.

Running Pyodide in a Web Worker keeps the page responsive. A worker falls
under the same policy (`worker-src` falls back to `script-src 'self'`). The
tested run is on the main thread.

## 5. Block headers

OpenTimestamps proofs are checked against Bitcoin block headers. The reader
supplies them, or the page fetches them, but only when the reader asks. The
page offers three sources, strongest first:

1. **A headers file the reader holds**: `HEIGHT HEX` lines, or consecutive
   80-byte headers with the first header's height. It is passed as
   `{"kind": "sparse"}` or `{"kind": "chain"}`, with `name` set to the file
   name.
2. **Two explorers compared**, the default once the reader agrees to a fetch.
   * For each block the proof names, the page fetches the header from
     mempool.space and from blockstream.info, through their Esplora API:
     `GET /api/block-height/{height}`, then `GET /api/block/{hash}/header`.
   * It passes the two answers as two sparse sources, each named by its origin
     (for example `mempool.space, fetched by this page`).
   * The verifier finds any disagreement and gives an invalid verdict. The page
     never chooses between the two answers itself.
3. **One explorer, trusted outright**, only if the reader picks it. The
   verdict's reliance names that explorer.

An explorer that is asked and does not give a block leaves that check not
made, which is never shown as a failed one:

* The certificate page gives the verdict on everything else, names the
  explorer and what it answered, and marks the Bitcoin link "could not be
  checked" (or "partly checked", where a record certificate carries the header
  itself). It does not use the other explorer's answer alone unless the reader
  chooses that.
* A check that fails is shown as failed whether or not an explorer answers.
* The table for many certificates names Bitcoin as what fixed a time only
  where the block was found at its height.
* The anchors page rests on the blocks as a whole, so it gives no verdict and
  says that nothing was found wrong and nothing was confirmed. It says that
  only when a host did not answer, never when the record itself is at fault.

Before fetching, the page says what the explorers learn:

* the block heights, which show roughly when the anchor was made;
* the reader's IP address;
* that the request comes from this page (browsers send the page's origin with
  a cross-origin request).

They learn nothing else about the document.

Both explorers allowed cross-origin reads (`Access-Control-Allow-Origin: *`)
when checked on 16 October 2026 at 23:27 UTC. They also returned identical
headers for blocks 971642 and 971659. If either stops serving the page, the
page offers the other alone, stated as one explorer trusted.

The page never passes `explorer`, which the entry point refuses. It fetches
nothing by transaction id, commitment or document hash, and it contacts no
OpenTimestamps calendar.

## 6. Roots and revocation

Browsers do not expose their trust store to a page. So the page ships the
roots of the authorities the Provenance Ledger uses (DigiCert and Sectigo, its
`docs/ANCHORING.md`).

* Each root is taken from the authority's own publication. Its URL, retrieval
  date and SHA-256 fingerprint are shown beside the verdict.
* The verdict names the root a token chained to.
* The page says these roots were chosen by the page, and lets the reader
  replace them with PEM files of their own.

The page does not fetch revocation lists. The reader may add lists they hold
(`crls`). Without them, the verdict says revocation was not checked, and the
page shows that.

## 7. Showing the answer

1. **The outcome.** The page shows the outcome word exactly as the verifier
   gives it: Valid, Invalid or Indeterminate.
   * The verdict's statement is always beside it.
   * The "Relied on" and "Does not establish" lists are on the same screen,
     without a click.
   * There is never a tick, seal or colour on its own; every status is spelt
     out in words.
2. **Every check**, with its id, status, summary and reasons. Checks may be
   folded, but warnings and failures start unfolded.
3. **The report.** The `html` the entry point returns is shown in an
   `<iframe sandbox srcdoc="...">`. The `sandbox` attribute is empty: no
   scripts, no same origin, no forms, no navigation. The report and the
   verdict's JSON can each be saved as they are.
4. **Errors.**
   * An answer with `error` is shown as "Could not check" with the error text,
     never as a verdict.
   * An answer with `internal: true` is a fault in the verifier. The page says
     so and links to [SECURITY_NOTE.md](SECURITY_NOTE.md), "Reporting a
     problem".
5. **The equivalent command line**, built from the file names the reader
   gave, so the result can be reproduced without the page:
   `fm-verify certificate certificate.pdf --file proposal.pdf --headers headers.txt --roots roots.pem`.
6. **The issuer key.** The certificate's issuer key (`did:key`) is shown with
   "compare it with a key the tenant publishes somewhere you trust".
   * The page keeps no list of tenants' keys and never names the holder of a
     key.
   * Doing either would make FundingMachine the authority the certificate is
     checked against.
7. **The words.** These follow standing ruling
   `shows-the-work-never-proves-no-AI`.
   * The page never calls a document human-written, authentic, original, free
     of AI, or verified by FundingMachine.
   * The certificate's scope statement is printed word for word, as the report
     prints it.
8. **The clock.** The verdict's `checked_at` comes from the reader's clock, and
   the page says so.
9. **Layout.** The page fits a 390-pixel screen without sideways scrolling,
   and can be used from the keyboard.

## 8. Conformance of the page

Before each deploy, the page's CI must do three things:

1. **The policy check.** Run `tools/pyodide/policy/check.mjs`, or its
   equivalent in the page's own test framework, against the build as it will
   be served: the same files, under the production policy header. It must find
   the expected outcomes, no policy violation, and the report frame rendered.
2. **The conformance suite, through the page.** Run
   `fm-verify conformance fixtures --implementation ADAPTER --kind certificate --kind ots --kind rfc3161 --kind chain --check-ids`.
   * `ADAPTER` takes `KIND CASE_DIR` ([CONFORMANCE.md](CONFORMANCE.md)) and
     turns the case into the page's request.
   * It runs that request in the built page, in a headless browser, and prints
     the verdict JSON.
   * Every case must conform.
3. **The wheel.** Check that the fm-verify wheel it ships has the SHA-256 of
   the release it names.

Any failure blocks the deploy.

## 9. What the page cannot show

Everything in [SECURITY_NOTE.md](SECURITY_NOTE.md) applies, plus three limits
of the page itself:

* **The host.** A reader using the page trusts the host to serve the wheel the
  page names, and the hash on display comes from that same host. The
  independent checks are rebuilding the wheel, or the command line on the
  reader's own machine.
* **The explorers.** Headers from explorers are only as good as the explorers,
  compared (section 5).
* **The roots.** They are the page's choice unless the reader replaces them
  (section 6).

## 10. Changes

* An addition keeps the version.
* A new version is needed for any change that alters what the page shows for
  a given verdict, or that loosens sections 1 to 3. It is made here first.
* Questions from the website side reach the Verifier session through
  Filipp's daily batch.

## 11. The anchors page (`hosted-page/1`)

`hosted-page/1` adds a second page: the Provenance Ledger's anchors, checked
from its public mirror at a commit the reader names. Its implementation is
`page/anchors.html` in this repository, assembled into a static site by
`tools/build_page.py`. Sections 1, 2 and 4 to 10 apply to it with the
changes below. The certificate page is section 12. Until section 12's page
took the front address, this page was `index.html`; a link to it by commit
(`/?commit=COMMIT`) still reaches it.

### 11.1 What it fetches

1. **The mirror at the commit named**, a commit of
   `Korentsvit/fundingmachine-anchors` given as 40 hexadecimal characters,
   from `https://raw.githubusercontent.com/Korentsvit/fundingmachine-anchors/COMMIT/anchors/`:
   * `index.jsonl`;
   * for each anchor it lists, `manifest.json`;
   * the files the manifest names (`root.preimage` and its proof files).
     The page fetches only names beginning `root.preimage`.

   The page states that this relies on GitHub to serve that commit's files.
   A file GitHub or the record fails to serve (HTTP 429 or 5xx, or no
   answer) is asked for up to six times over 15 seconds. After that the
   check stops with an error and gives no verdict.
2. **The second source**, unless the reader turns it off: the Ledger's own
   record at `https://fundingmachine-ledger.vercel.app/api/anchors`.
   * The page asks the record for each file by its path and SHA-256
     (`?path=P&sha256=H`).
   * It shows whether the record held the same bytes for every file, and
     lists every file it did not.
   * The verdict is always on the mirror's bytes; the record's are only
     compared.
3. **Block headers**, as section 5, for the heights the proofs name
   (`fmverify.api.bitcoin_heights`) and no others.

The page asks GitHub's API for nothing, so the reader names the commit. The
page's default is the commit of the newest verdict under
`verdicts/ledger-anchors/` when the page was built.

### 11.2 Verifying

The page passes the files to the library entry point's `ledger-anchor-set`
kind ([API.md](API.md)). That gives the verdict `fm-verify anchors DIR --all`
gives on a checkout of the same commit:
* `tests/test_anchor_set_api.py` checks the two agree on the fixtures;
* on the mirror at 0a6189f, with the same headers and roots, they were
  identical on 17 October 2026.

### 11.3 What it loads, and the policy

* **One HTML file and one module.** The page's own script and style are
  inline, one of each, and allowed by their hashes. There is no other inline
  script or style. `common.mjs`, from the page's own origin, holds what the
  two pages share: requests, the verifier's loading, block headers and how
  checks are written out.
* **Beside it, from its own origin:**
  * Pyodide's files, cryptography and what it depends on (section 2);
  * the fm-verify wheel of the release it pins (section 11.7);
  * `site.json`, which names the wheel with its SHA-256 and its address in
    the release, the versions, the roots with their provenance and the
    default commit;
  * `roots.pem`;
  * `NOTICE`: every third-party file served, its version, the licence its
    own package states, where its licence text is, and its source. The
    wheels carry their licence files inside them. For the files that do
    not, the build fetches `LICENSE-pyodide.txt`, `LICENSE-python.txt` and
    `LICENSE-openssl.txt` from each project's own repository at the version
    served (Pyodide 0.27.7, CPython 3.12.7, OpenSSL 1.1.1w), keeping each
    only if its SHA-256 is the one pinned in `tools/build_page.py`. The
    build refuses a Pyodide whose lock file states other versions. No
    licence text accompanies the two roots at their publishers' addresses;
    `NOTICE` says so, and serves them by the owner's decision of 19 October
    2026.

The page must send this policy as an HTTP header:

```
default-src 'none'; script-src 'self' 'wasm-unsafe-eval' SCRIPT_HASHES; connect-src 'self' https://raw.githubusercontent.com https://fundingmachine-ledger.vercel.app https://mempool.space https://blockstream.info https://dns.google https://cloudflare-dns.com; style-src PAGE_STYLE_HASHES REPORT_STYLE_HASH; img-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
```

* `SCRIPT_HASHES` and `PAGE_STYLE_HASHES` are the hashes of the inline
  script and the inline style of each page (this one and section 12's), so
  one policy serves every path. `REPORT_STYLE_HASH` is `fmverify.report.CSP_STYLE_HASH`.
* `tools/build_page.py` writes the filled policy to `csp.txt` and `_headers`,
  with the other headers of section 3.
* Against `hosted-page/0`, this is the loosening that makes it a new version:
  * `connect-src` adds GitHub's raw host and the Ledger's record;
  * the page's own script and style are inline by hash rather than files.

  `style-src` no longer allows `'self'`. There is still no `'unsafe-eval'`
  and no `'unsafe-inline'`.

### 11.4 Roots

The build fetches each root from its authority's own publication. It keeps
a root only if its SHA-256 is the one pinned in `tools/build_page.py`:

| Root | From | SHA-256 |
| --- | --- | --- |
| DigiCert Trusted Root G4 | `https://cacerts.digicert.com/DigiCertTrustedRootG4.crt` | `552f7bdc...` |
| USERTrust RSA Certification Authority | `http://crt.usertrust.com/USERTrustRSACertificationAuthority.crt`, Sectigo's address for it, served over HTTP | `e793c9b0...` |

* For the second root, the pin is what is trusted, not the transport.
* The roots are third-party files, so they are fetched at build time and not
  committed.
* The page lists each root with its address, retrieval date and fingerprint,
  says they are its choice, and lets the reader use PEM files of their own
  (section 6).

### 11.5 What it shows

Everything section 7 requires, and:

1. **The source:** the commit, and the result of the record comparison.
2. **The headers relied on:** for each one, its height, its block hash
   (computed by the page) and the header itself, offered for saving as
   files the command line takes.
3. **One row per anchor:** its outcome, and either its earliest Bitcoin
   block with that block's header time, or "pending".
4. **Every check,** with the checks of any anchor that has a warning or a
   failure.
5. **The command line,** with `roots.pem` and the header files offered for
   saving:

```sh
git clone https://github.com/Korentsvit/fundingmachine-anchors
git -C fundingmachine-anchors checkout COMMIT
fm-verify anchors fundingmachine-anchors/anchors --all --headers headers-mempool.space.txt --headers headers-blockstream.info.txt --roots roots.pem
```

### 11.6 Conformance of the page

The `page` job in `.github/workflows/tests.yml` builds the site and runs
`tools/pyodide/page/check.mjs` in Chrome, under the site's own policy. Its
inputs are the mirror at 98e2443 and the headers committed with
`verdicts/ledger-anchors/2026-10-17T1218Z`, and it answers the four hosts
from those copies. It checks five cases:

* the plain run: valid, with the record comparison stated;
* one explorer giving another block's header: invalid;
* the record lacking a file: the difference shown;
* a commit the mirror lacks: "Could not check";
* a 390-pixel screen: no sideways scrolling.

The first case also runs on the whole mirror at the page's default commit,
the newest filed verdict's. On 25 December 2026 the first live check found
that the page could no longer do this: the mirror had grown past 100 MB, more
than one JSON string can carry into Python. The page now passes each file on
its own, and this case keeps it so.

On 17 October 2026 the built page also ran against the real hosts, from the
Verifier session. It reached the command line's verdict (32 anchors, 31
confirmed in Bitcoin), the record holding the same bytes for all 161
files, in 26 seconds and with no policy violation.

### 11.7 Release

The page stays in this repository until the owner releases it. On
3 November 2026 the owner asked for it at verify.fundingmachine.ai. Only the
workflow `.github/workflows/deploy-page.yml` deploys it, through the
two-key gate (`gate/README.md`, path `page`): run by hand from main with
a gate record's name and the commit it keys, it stops unless both keys
are recorded for that commit, checks that commit out, and refuses it
unless it is on main and the record is named
`page-<pinned tag>-<first 7 characters of the commit>`. It then builds
the site with the pin below, runs the cases of
sections 11.6 and 12.6 on that build, deploys exactly those files to the page's own
project on the owner's host (not the website's), with `_headers`' headers on
every path (`tools/vercel_config.py`), and then checks that the address
serves every file byte for byte as built, with the policy header
(`tools/check_served_page.py`), looking again for about two minutes while
the address still answers from before the deploy. Any failure stops it.
The build reads no clock: the same commit builds the same bytes on any
day, so the `SHA256SUMS` a review keys is the one that deploys. The two
roots name the date their SHA-256 was pinned, 17 October 2026.

A released page serves a tagged release's own wheel, not a build of a
checkout:

1. After the release is published, `page/release.json` is committed by pull
   request. It names the tag, the full commit it is on, the wheel's file
   name and the SHA-256 of the wheel the release published.
2. The site is built with the pin:

   ```sh
   python tools/build_page.py SITE --pyodide DIR --release page/release.json [--wheel FILE]
   ```

   The build downloads the wheel from the release's own address (or takes
   the local copy given with `--wheel`). It refuses the wheel unless its
   name and SHA-256 are the pinned ones. It also refuses a release whose
   wheel does not define what the pages import (`verify`, `verify_json`
   and `bitcoin_heights` in `fmverify/api.py`, `extract` in `fmverify/pdf.py`,
   read without running them).
3. The page then shows the release by its tag, its address and its commit.
   Its command line installs that wheel by its address with the pinned hash
   (`pip install "URL#sha256=HASH"`), which pip refuses if the bytes differ.

Without `--release` the build makes the wheel from the checkout, and the
page says it is not a tagged release. CI builds and checks the page that
way (section 11.6). On 19 October 2026 the release path passed the five
cases of section 11.6 in Chromium from the Verifier session, with a wheel
built from main given by `--wheel`. The same day the build refused
v0.1.0's published wheel, which lacks `bitcoin_heights`.

From 20 October 2026 `page/release.json` pinned v0.2.0 (commit c29b66d,
wheel SHA-256 `c115240d...`), the first release the page can run. From
31 October 2026 it pinned v0.3.1 (commit c5180a2, wheel SHA-256
`af5aee77...`), and from 4 November 2026 v0.4.0 (commit ff49ada, wheel
SHA-256 `1c78ab93...`). On 25 December 2026 it pinned v0.5.0 (commit d063295,
wheel SHA-256 `120ceb98...`), and that evening v0.6.0 (commit
9487867, wheel SHA-256 `0897f351...`). Since 26 December 2026 it pins v0.7.0
(commit 36a4a34, wheel SHA-256 `0d6c77d0...`), the newest release, after its
published wheel matched one built again from that commit. CI also builds the page with the pin, the wheel taken from the release's own
address, and runs the five cases on it. For a pinned page the first case
also requires the page to name the release by its tag, address and commit,
to find the pinned hash in the wheel it loaded, and to give the install
line with the release's address and hash.

## 12. The certificate page (`hosted-page/2`)

`hosted-page/2` is the certificate page of `hosted-page/0`, built, and the
site's front page. Its implementation is `page/index.html`, assembled with
section 11's page by `tools/build_page.py` and deployed with it (section
11.7). Sections 1 to 8 apply with the changes below. Section 11.3's policy
replaces section 3's: the page's script and style are inline by hash.

### 12.1 What the reader gives

* The certificate, as PDF or JSON. A ledger certificate goes to the entry
  point's `certificate` kind and a record certificate to
  `record-certificate`. The page learns which it is, and which block heights
  its proof names, through the verifier's own PDF reader
  (`fmverify.pdf.extract`), so the page and the verdict never read two
  different certificates out of one file.
* `certificate.sig`, for a record certificate in JSON form. Without it the
  page asks for it and gives no verdict.
* Optionally the document, the events (`{"events": [...]}` or a bare list),
  the full authorship map,
  a headers file, PEM roots and PEM revocation lists.
* Or the example: `certificate.pdf` of
  `verdicts/certificates/2026-10-17T2110Z`, a real certificate its holder
  published on 19 October 2026, served by the site itself.

Pressing Check is the reader's agreement to fetch headers (section 5), and
the page says beside the button who learns what. A certificate that names no
block causes no request at all.

### 12.2 What it shows

The outcome and the statement come first, then the certificate's own scope
statement, then the checks laid out link by link: the document, the issuer's
signature, the hourly root, the anchor, the time-stamping authorities, the
Bitcoin block and the writing history.

* Each link takes the worst status among its checks, in words: "holds",
  "holds, with a warning", "fails", "partly checked" or "not checked". The
  grouping changes no status and adds none. A check the grouping does not
  know is listed under "Other checks".
* A link nobody checked says why in one sentence.
* Beside every outcome that is not invalid, where the issuer's signature was
  checked (a version the verifier does not read stops before it), and again directly above a marked
  text, the page shows the issuer's key and says that anyone can make one and
  sign under any name, so the reader must compare it with the key the company
  or the Ledger gives them. The page keeps no list of keys.
* **Is it the Ledger's key?** A button beside the outcome asks the Ledger
  whether it made this one key
  (`https://fundingmachine-ledger.vercel.app/api/keys?did=`, contract
  `ledger-keys/v0`, the Ledger's `docs/KEYS.md`). Nothing is asked until the
  reader presses it, and the page says beside it that the key is sent, to
  whom, and that nothing else is. Only a 404 that says `key_unknown` is "no";
  an answer about another key, in another form, or none is "not checked",
  which says nothing about the key. The answer is the Ledger's word: it
  stands beside the verdict and never changes it. Where the signing key was
  replaced after the hour was sealed, the same press asks about the issuer's
  key first, then each earlier key the certificate rests on, and stops at the
  first one the Ledger did not make. A forged handover passes every offline
  rule and fails there.
* **What a replaced key's answer means.** A stolen key can write any date it
  likes, but nobody can make an outside proof in the past. So where the
  Ledger has stopped using the key that signed the hour's root, the first
  proof from outside (a token that held, or the time of the Bitcoin block)
  must be no later than a day after the key's `until`, or the recorded leak
  if that is earlier. The day is this page's allowance: an hour is sealed and
  anchored after it ends, and Bitcoin takes hours more. A later proof, or
  none for the issuer's own replaced key, is "Take care". So is a handover
  later than its signer's `until`, and any leak of an earlier key; where the
  certificate and the Ledger record different leaks, the earlier counts, and
  a handover at or after it is "No". A doubt never ends the questions, and
  the worst answer comes first. `tools/pyodide/page/keys_test.mjs` holds each
  of these rules.
* A document can be signed again. Given the later events too, the statement
  says which of the signatures the certificate belongs to; later events are
  never held against it.
* **What changed after it was first signed.** Given the events, and only where
  their chain held, the page lists each change recorded between the first
  signature and the certificate's own, with the reason its event carries
  (`ledger-event/v0.2`, the Ledger's `docs/EVENT_CONTRACT.md`). Three ways of
  having no reason stay apart: `not_stated` was asked and none was given,
  `not_known` was changed outside the record so nobody was asked, and for an
  event of v0 or v0.1 no reason was asked, because it has no place for one.
  Why a source was detached is recorded in every version and shown with the
  change. The list appears only where the file holds each event the
  certificate covers once and in order; anything else in the file, which the
  verifier passes over, is never listed. An explanation is only said to exist: the
  event holds its hash. Events after the certificate's signature are counted,
  not listed, because the verdict does not cover them. The list is the page's
  own reading of events the verifier checked, and changes no verdict.
* A certificate can be valid before its hour is anchored. The page then says
  beside the outcome that nothing outside the issuer fixes its time yet, and
  to ask for it again later.

* **How this text was written.** Given the full authorship map, with a wheel that
  reads it (v0.5.0 or later; an older pin hides the box and says a map handed
  over was not checked), the page shows the document's text with each part
  marked: recorded as typed, brought in, written by a tool, changed by a tool. The marks
  come only from `certificate.authorship_text`, so only over the certified
  bytes and only where the map's parts fit them. The marks are lines and
  labels as well as colour, the same is given as a table, and a note says what
  is counted and that this is not a test for AI. The text stays in the tab.
* The map and the text can come inside the certificate's PDF, as
  `authorship.json` and `application.txt`. The page then says that the PDF's
  printed pages were not compared with them.

### 12.3 The hand-over

The Ledger's own page can open this one and pass it a certificate, so that a
reader need not save and choose files.

1. If the page has an opener, it posts `{fm: "fm-verify/ready", version: 1}`
   to it, addressed to `https://api.fundingmachine.ai` only.
2. It accepts
   `{fm: "fm-verify/handoff", version: 1, files: [{role, name, bytes}]}` from
   that origin only. `role` is `certificate`, `signature`, `document`,
   `events` or `authorship`, and `bytes` is an `ArrayBuffer` of at most 64 MiB. A message
   without a certificate is ignored.
3. Nothing is checked, and nothing fetched, until the reader presses Check.
4. The page posts nothing else: not the outcome, and not that it was read.

### 12.4 The timeline

One ring (`page/ring.mjs`), beside the form here and on the anchors page,
draws two kinds of anchor from `anchors.json`, which the build writes from the
newest verdict filed under `verdicts/ledger-anchors/`:

| Mark | What it is | Who checked it |
| --- | --- | --- |
| Circle | an anchor of the public mirror: a root over the hashes of FundingMachine's own published records | that verdict, every one |
| Diamond | an anchored hour of the event store, which certificates rest on, at the hour's close | nobody yet: the Ledger's listing states it, and checking a certificate checks its hour |

* A spoke is a day, and a place along it an hour of that day (UTC), midnight
  on the inside. Colour tells the months apart, and each is named.
* A thread runs from each mark to the hour of the day, on the clock in the
  middle, in which the first Bitcoin block its proof names was made, by the
  time in that block's header. The build stops if the filed headers do not
  hold that block, or give it another merkle root than the listing does.
* A bar outside the ring gives the day's longest wait for a block.
* The two kinds differ by shape. A hollow mark has no block yet, and no
  thread. Neither shape nor colour says anything about quality.
* The threads draw themselves once when the page opens. Nothing else moves
  unless the reader plays the days. Where the reader has asked for reduced
  motion nothing moves, and the day slider still works.
* At rest the ring shows one certificate hour, the first, with its block.
  Every mark can be read by pointer, by arrow key and in a table, and every
  hour of the clock by pointer.
* Under the figure, "What these numbers count" says how to read it, what each
  number counts, what it does not, and where it comes from.
* `/?at=TIME#timeline` opens the page at one mark, by its `at` in
  `anchors.json`: an anchor's time, or an hour's start.
* `anchors.json` is readable from any site (`Access-Control-Allow-Origin: *`
  on every path; the files are public and the site sets no cookie).
* When a valid certificate's anchored root is one of the marks, the ring
  names it "Your certificate". For any other verdict it does not.

### 12.5 Limits

* The report the page offers is the verifier's own (section 7.3). The link by
  link layout is the page's, so a program should read `verdict.json`.
* A record certificate names no document file, so a document given with one
  is not compared, and the page says so.

### 12.6 Conformance of the page

`tools/pyodide/page/certificate.mjs` runs in Chrome, in the same jobs as
section 11.6 and under the same policy. It checks:

* the public example, valid, with every link's status, and no request before
  Check nor to any host but the two explorers;
* the JSON form, with and without its signature;
* one figure changed after signing, one explorer disagreeing, another
  document, and a file that is no certificate: none is valid;
* a certificate with no root yet;
* many certificates in one drop (section 14);
* the authorship map, in its own file and in the PDF: every part marked as
  the map has it, on a phone's width too, and none after an altered map; and
  several files in one drop, each taken for what it is;
* the hand-over, taken from the named origin and refused from another;
* the timeline at 1280 and 390 pixels: every anchor drawn, played, read by
  key and listed, with no sideways scrolling;
* section 8's conformance suite, and the `record-certificate` kind, through
  the verifier the page loaded: every case's outcome and failing checks.

`page-live.yml` runs the served address the same way with nothing stood in
for (`tools/pyodide/page/live.mjs`), by hand after a deploy and once a day:
the public example against the real explorers, the timeline against
`anchors.json`, a certificate from the Certify page dropped in with its
document and events (`verdicts/certificates/2026-12-25T0302Z`, where every
check must pass), a certificate PDF that carries its text and its authorship
map (every part must be marked), a certificate the Ledger issued across a key
change (`verdicts/certificates/2026-12-25T2227Z`, where the Ledger must know
both keys), a test certificate changed after an earlier signature (each change
listed with its reason),
one signed with a passkey and one
whose events hold a withheld id, both from the live Ledger, three certificates in one drop, and every anchor of the mirror at the anchors page's own
commit with the Ledger's record compared.

## 13. The application received, against the certified text

A certificate says which exact text it covers. It cannot say that the
application on a funder's desk is that text: the application arrives as a Word
file, a printed PDF or a web form, and never has the certified file's hash.
The certificate page (section 12) therefore compares the two word by word.

1. **When.** Only under a verdict that is not invalid, and only against a text
   whose bytes the certificate covers (`certificate.file` passed). One case
   more: the reader gave the application itself as the document, so the
   verdict is invalid for that file alone, and the certificate's PDF carries
   `application.txt` with the very hash the issuer signed. That text is then
   compared, and the page says why the verdict is invalid.
2. **What is read.** A `.docx` file's main text with its tables, text boxes,
   footnotes and endnotes (`page/doc_text.py`, the standard library under
   Pyodide); a plain text file; or pasted text, which is how a PDF is
   compared. Tracked changes are read as accepted, and that is said. What
   cannot be read says why, and nothing is guessed. An applicant gains from
   "the same words", so the reader expects a file made to deceive it: names
   count only in Word's own namespaces, and a file with two main texts or two
   parts of one name is refused. Where Word can show other words than the file
   gives this page, the answer is "This page cannot tell" and the reason:
   alternate content that differs, text in elements that are not Word's, text
   crossed out or hidden by itself, by a style or in a field's code, a direction turned
   round, boxes and fields Word fills again (every field but links, contents,
   references and citations), a table row, a cell or a paragraph's end marked
   as deleted, and another document brought in. No list of such tricks is
   complete, so under a Word file that passes the page says that these are the
   words the file holds, and how to compare the words Word shows.
3. **What counts.** Words, digits and punctuation in their order, after
   Unicode normalisation form C. Line breaks, spacing, bullets, invisible
   characters, ligatures, and the forms of quotation marks and dashes do not
   count, nor does a dash that opens a line before a letter, as in a list,
   unless a figure stands in the next three words: there it can be a minus.
   A dash left out that only one of the texts has is named under the verdict
   with the words after it, because it can be a minus before an amount in words.
   One before a changed or added word is shown with that word.
   Capital letters, accents, superscripts and look-alike letters of
   other alphabets do. A word broken at a line's end is joined only into a
   word the certified text has, and its hyphen dropped only between letters.
   A character that turns the order of the text round makes its word differ.
4. **What is shown.** First, if so, that the certificate itself is not
   confirmed. Then one of: the same words; the certified text whole, with
   other words before, between or after it (a form's own questions); not the same text; another
   document. Then every difference with its surroundings: changed, missing,
   added within the text, or eight or more words moved. Those with a figure
   come first. All of them can be saved as a CSV file in which no cell can
   start a formula.
5. **What it is not.** The comparison is the page's own work. It is not part
   of the verdict or of `verdict.json`, it never changes either, and it
   does not wear the verdict's colours.
6. Nothing given here leaves the tab, and no request is made for it but for
   the page's own `doc_text.py`.

`tools/pyodide/page/compare_test.mjs` holds the comparison to its properties:
over 1,500 random edits the words left as equal are equal, every word is
counted once, and "the same" is said only of the same words. The browser run
covers the rest under the page's policy, on a phone's width.

## 14. Many certificates in one drop (`many.html`)

A funder closes a call with hundreds of applications. This page checks up to
500 certificates at a time and gives one table and one CSV file.

1. **What is read.** PDF and JSON files, chosen, dropped, or a folder with
   the folders in it. A record certificate as JSON needs the `.sig` file of
   the same name beside it. Other files are named and not looked at.
2. **Each verdict** is the verifier's, for the certificate alone, exactly as
   in section 12: same wheel, same shipped roots, and both block explorers
   for each block. A block that either explorer does not give is left out and
   named, so that one certificate naming no real block leaves the others
   alone; one naming more than 12 blocks is sent to the page of section 12.
   The files are checked one after another and the reader can stop.
   Beside the form each file is one line (`page/flow.mjs`), from the file to
   what fixes its time to the answer. It repeats the table and adds nothing;
   a file that is not valid, or that could not be read, or whose signature
   could not be, passes the middle by, because nothing is said of its time.
3. **What only shows across the files** is the page's own work and no
   verdict: the same file twice; the same certificate in another form or
   issued again; two certificates for the same text or the same writing
   record; and which certificates one key signed, a replaced key counted as
   one signer once the Ledger has confirmed both. Nothing is compared for a
   certificate whose signature did not hold or was not checked, because nobody
   vouches for its words, and neither its key nor its figures are shown. Anyone can sign a certificate that names a
   rival's text, so a mark says that nobody has confirmed the other's key
   until the Ledger has, and is taken back when the Ledger did not make it.
   Each file is read on its own: one made to break the page breaks its own
   row. File names are shown without characters that hide or turn text.
4. **The table**: the verdict with the reasons, the date of issue, what fixes
   the time (Bitcoin, time-stamping authorities, or nobody but the issuer
   yet), the shares by origin as signed, the key, and the certified text's
   hash. A certificate that is not valid, repeats another, has no outside
   time or a doubtful key counts as needing a look. The CSV file holds the
   same with whole hashes, and no cell can start a formula.
5. **The keys.** One button asks the Ledger about every key, each once, by the
   rules of section 12.2, and gives up after three failures in a row.
   Nothing is asked before. A certificate whose key the Ledger did not make
   is no longer counted or shown as valid, here and in the CSV file: it is
   "Not the Ledger's".
6. **The companies.** The reader can write a web address after each file's
   name, or paste both columns from their own list of applicants, and ask in
   one press whether each company lists its certificate's key. The rules, the
   answers and their words are those of section 15. A line that names no file
   here, could mean two, gives a file a second address or holds no address is
   named and not asked. Each address is asked for once from each service, and
   a service that fails three times in a row is left alone. A folder written
   in a line has to agree with the one the page shows, whole names only. "Not listed" is no
   reason for a look. Two companies given for certificates of one key are.
7. No file, file name or hash leaves the tab. The explorers learn the block
   heights, the Ledger, once asked, the keys, and the two DNS services, once
   asked, the companies' addresses: the page says that those two could learn
   who applied.

## 15. Whose certificate it is: the company's own word

A certificate names a key, and the Ledger can say that it made the key
(section 12.2). It does not say whose key it is, because an answer by company
would show who the companies are. A funder who does not know the sender still
has to ask. So a company can say it itself, at the one place its readers
already know: its web address.

1. **The record.** The company adds a TXT record to its own domain:

   | Name | Value |
   | --- | --- |
   | `_provenance-ledger.company.com` | `ledger-key=did:key:z6Mk...` |

   One record for each key. When a key is replaced, the new one is added and
   the old one stays, so that earlier certificates can still be checked. A
   leaked key's record is taken away. Any other record at the name is passed
   over. The page shows the exact record for the certificate it checked, and
   `/#list-your-key` explains it.
2. **What a company gives up.** One key signs all its certificates. Once the
   key is listed, anyone who holds one of them, an older one too, can tie it to
   the company. The record is public and can be read without a certificate, and
   taking it away does not undo what others have seen. The page says so before
   the company adds it.
3. **The address is the reader's.** The reader types it. The page never
   suggests one from the certificate, a file or the hand-over, and says not to
   copy it from the application: a forger would name their own. A web address
   or an e-mail address is cut to its domain, and only a leading `www.` is
   dropped.
4. **Who is asked.** Nothing before the reader presses the button. Then
   `dns.google` and `cloudflare-dns.com`, each by its JSON interface, for the
   TXT records at that name, and the Ledger about the key. The two services
   learn the domain and the reader's IP address, and nothing of the
   certificate. Google is told not to pass the reader's network on
   (`edns_client_subnet=0.0.0.0/0`).
5. **The answers.**

   | Answer | When |
   | --- | --- |
   | Yes | both services show this key, and the Ledger's answers about the key (section 12.2) raise no doubt |
   | Take care | both show it, and the Ledger did not make it, records a leak, or raises another doubt |
   | Not this key | the address lists keys, and not this one: forgotten, taken away after a leak, or not its own |
   | Not listed | it lists none, which says nothing for or against the certificate |
   | Not settled | only one of the two shows it |
   | Not checked | one of the two, or the Ledger, gave no full answer |

6. **What a yes means.** Whoever controls the domain today says that the key is
   its own. The key confirms nothing back: anyone who holds a certificate of
   another company could list that company's key at their own address, and get
   a yes for it. The answer says so. It is also not proof of who controls the
   domain in law, nor of who wrote the text. A later version could close the
   gap: the holder of the key signs the domain's name, and the record carries
   that signature.
   The answer stands beside the verdict and never changes it.

`tools/pyodide/page/company_test.mjs` holds the rules, `certificate.mjs` runs
every answer in Chrome, and the daily live test asks both services about
`example.com`, which lists no key. To ask without this page:
`nslookup -type=TXT _provenance-ledger.company.com`.

## 16. How it was signed

With the events, the page says how the certificate's signature was made
(`ledger-event/v0.3`, `certificate.signing`, read since v0.7.0). A passkey's
own signature is checked over the very sign event, and the page adds that it
does not show which person holds the passkey. Anything else is shown as what
the writing program reports. The website the browser names is repeated and not
judged. An event in which the Ledger withholds a person's id leaves the answer
at "could not be checked": what is shown of it rests on the Ledger's word.
