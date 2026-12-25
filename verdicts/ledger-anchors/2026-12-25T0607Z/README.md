# Ledger anchors, 25 December 2026, 06:07 UTC

The Provenance Ledger's anchors, verified by fm-verify from the Ledger's
public mirror repository.

**Verdict: 262 anchors valid, confirmed in Bitcoin.** 3 more anchors hold on their RFC 3161 tokens. Their Bitcoin proofs are still pending, so they have no verdict yet.

Since the [00:19 UTC verdict](../2026-12-25T0019Z), 5 anchors have a verdict for the first time, marked "new" below.

## Source

* **The mirror.** https://github.com/Korentsvit/fundingmachine-anchors, a public repository needing no login. It holds
  the Ledger's `anchors` branch with its whole history.
* **The commit read.** `ce83b7910f7dd09df41c224fe341691f04ea18f4`, from a checkout. It has
  354 commits, the first being `da6c9ce201fa7f7c579ce2577e54c92b9a8864d2`. Under `anchors/`
  it names 265 anchors.
* **Cross-check: the Ledger's HTTP record.**
  * https://fundingmachine-ledger.vercel.app/api/anchors, copied by `tools/fetch_ledger_record.py`, which keeps a file only
    if it matches the listing and the server's hash.
  * Its listing is [`listing.json`](listing.json), SHA-256
    `7040f0e61779ea09b3b902add3b4708a19e3caeb1dd276dd003af209971d6d06`. It names 265 anchors and 1380 files.
  * 1380 of those files are identical, byte for byte, to the mirror's at that commit.
  * The mirror holds 2 more files: `anchors/tsa/digicert.pem`, `anchors/tsa/sectigo.pem`. This verdict did not use them.

## What the verdict relied on

* **Bitcoin block headers:** [`headers.txt`](headers.txt), 228 headers at heights 971782 to 981499.
  * Bitcoin block headers: 223 of these 228 taken from verdicts/ledger-anchors/2026-12-25T0019Z/headers.txt, written earlier by this tool when two explorers had agreed on them; the others, if any, fetched 2026-12-25T05:55:45Z from https://mempool.space/api and https://blockstream.info/api, where every explorer gave the same header. Each hashes to the block hash given. The verdict relies on these explorers for which block is at each height.
  * fm-verify checked each header's proof of work and that it hashes to the block it is given for.
  * A reader with a Bitcoin node can check the headers themselves.
* **Roots of trust for the RFC 3161 tokens:** `/etc/ssl/certs/ca-certificates.crt`.
  * Tokens chain to CN=DigiCert Trusted Root G4,OU=www.digicert.com,O=DigiCert Inc,C=US (SHA-256 `552f7bdc...`); the mirror's `anchors/tsa/digicert.pem` has the same fingerprint.
  * Tokens chain to CN=USERTrust RSA Certification Authority,O=The USERTRUST Network,L=Jersey City,ST=New Jersey,C=US (SHA-256 `e793c9b0...`); the mirror's `anchors/tsa/sectigo.pem` has the same fingerprint.
* **Revocation:** not checked; no revocation lists were given.

## Results

| Anchor | Root | Files | Verdict | Earliest Bitcoin block (its header's time) | Earliest RFC 3161 time |
| --- | --- | --- | --- | --- | --- |
| 2026/10/16/232709Z | 052e617f2adb... | 412 | valid | 971782 (2026-10-16T23:35:57Z) | 2026-10-16T23:27:10Z (DigiCert, Inc.) |
| 2026/10/16/233452Z | e7eefd05671a... | 427 | valid | 971785 (2026-10-17T00:52:05Z) | 2026-10-16T23:34:53Z (DigiCert, Inc.) |
| 2026/10/16/234029Z | f81ac6b63c86... | 434 | valid | 971785 (2026-10-17T00:52:05Z) | 2026-10-16T23:40:34Z (DigiCert, Inc.) |
| 2026/10/16/234111Z | 3824a570d347... | 435 | valid | 971785 (2026-10-17T00:52:05Z) | 2026-10-16T23:41:13Z (DigiCert, Inc.) |
| 2026/10/16/234518Z | 17aa63f3d2ab... | 440 | valid | 971785 (2026-10-17T00:52:05Z) | 2026-10-16T23:45:20Z (DigiCert, Inc.) |
| 2026/10/16/234552Z | f7ec96cbaebd... | 442 | valid | 971785 (2026-10-17T00:52:05Z) | 2026-10-16T23:45:53Z (DigiCert, Inc.) |
| 2026/10/17/001612Z | 9f3d56897400... | 504 | valid | 971785 (2026-10-17T00:52:05Z) | 2026-10-17T00:16:14Z (DigiCert, Inc.) |
| 2026/10/17/001953Z | db737595b9f0... | 507 | valid | 971785 (2026-10-17T00:52:05Z) | 2026-10-17T00:19:54Z (DigiCert, Inc.) |
| 2026/10/17/002826Z | 53a2ad653f6a... | 511 | valid | 971785 (2026-10-17T00:52:05Z) | 2026-10-17T00:28:27Z (DigiCert, Inc.) |
| 2026/10/17/003200Z | a809b58d68f0... | 512 | valid | 971785 (2026-10-17T00:52:05Z) | 2026-10-17T00:32:02Z (DigiCert, Inc.) |
| 2026/10/17/003729Z | 1a51c65b0bdf... | 521 | valid | 971785 (2026-10-17T00:52:05Z) | 2026-10-17T00:37:30Z (DigiCert, Inc.) |
| 2026/10/17/004503Z | 82e867bb7a55... | 528 | valid | 971785 (2026-10-17T00:52:05Z) | 2026-10-17T00:45:04Z (DigiCert, Inc.) |
| 2026/10/17/004730Z | eeae96132d4f... | 530 | valid | 971785 (2026-10-17T00:52:05Z) | 2026-10-17T00:47:31Z (DigiCert, Inc.) |
| 2026/10/17/005019Z | 00b76714d985... | 533 | valid | 971786 (2026-10-17T01:09:27Z) | 2026-10-17T00:50:20Z (DigiCert, Inc.) |
| 2026/10/17/005158Z | eca6ec60f50e... | 535 | valid | 971786 (2026-10-17T01:09:27Z) | 2026-10-17T00:52:00Z (DigiCert, Inc.) |
| 2026/10/17/005526Z | fd5ea1cdf2d0... | 536 | valid | 971788 (2026-10-17T01:32:06Z) | 2026-10-17T00:55:28Z (DigiCert, Inc.) |
| 2026/10/17/005854Z | b3a00cc21931... | 537 | valid | 971788 (2026-10-17T01:32:06Z) | 2026-10-17T00:58:55Z (DigiCert, Inc.) |
| 2026/10/17/005947Z | d65f99c19ce3... | 538 | valid | 971788 (2026-10-17T01:32:06Z) | 2026-10-17T00:59:49Z (DigiCert, Inc.) |
| 2026/10/17/044207Z | c7f0d4989b52... | 573 | valid | 971813 (2026-10-17T05:42:00Z) | 2026-10-17T04:42:11Z (DigiCert, Inc.) |
| 2026/10/17/055804Z | 534a5198551b... | 576 | valid | 971817 (2026-10-17T06:17:44Z) | 2026-10-17T05:58:05Z (DigiCert, Inc.) |
| 2026/10/17/092037Z | 2856629c2c93... | 591 | valid | 971835 (2026-10-17T09:29:06Z) | 2026-10-17T09:20:42Z (DigiCert, Inc.) |
| 2026/10/17/092449Z | 26efb66740e8... | 594 | valid | 971836 (2026-10-17T09:35:00Z) | 2026-10-17T09:24:51Z (DigiCert, Inc.) |
| 2026/10/17/092636Z | 7d5469263da2... | 596 | valid | 971836 (2026-10-17T09:35:00Z) | 2026-10-17T09:26:38Z (DigiCert, Inc.) |
| 2026/10/17/092720Z | 25b5ebf022f0... | 598 | valid | 971836 (2026-10-17T09:35:00Z) | 2026-10-17T09:27:22Z (DigiCert, Inc.) |
| 2026/10/17/093026Z | 1b16f6f275f6... | 599 | valid | 971838 (2026-10-17T09:58:58Z) | 2026-10-17T09:30:27Z (DigiCert, Inc.) |
| 2026/10/17/093420Z | a56bffbd12d9... | 601 | valid | 971838 (2026-10-17T09:58:58Z) | 2026-10-17T09:34:22Z (DigiCert, Inc.) |
| 2026/10/17/094450Z | 75027ac2ca82... | 606 | valid | 971838 (2026-10-17T09:58:58Z) | 2026-10-17T09:44:51Z (DigiCert, Inc.) |
| 2026/10/17/111126Z | 72d3c273c9c1... | 629 | valid | 971847 (2026-10-17T11:26:36Z) | 2026-10-17T11:11:28Z (DigiCert, Inc.) |
| 2026/10/17/111302Z | 13f113cfd763... | 631 | valid | 971847 (2026-10-17T11:26:36Z) | 2026-10-17T11:13:03Z (DigiCert, Inc.) |
| 2026/10/17/111338Z | d5ffda5228d8... | 632 | valid | 971847 (2026-10-17T11:26:36Z) | 2026-10-17T11:13:40Z (DigiCert, Inc.) |
| 2026/10/17/111706Z | f35568c3d81c... | 633 | valid | 971847 (2026-10-17T11:26:36Z) | 2026-10-17T11:17:08Z (DigiCert, Inc.) |
| 2026/10/17/120758Z | a3549c327f64... | 640 | valid | 971858 (2026-10-17T12:20:03Z) | 2026-10-17T12:08:00Z (DigiCert, Inc.) |
| 2026/10/17/134912Z | 066825d3889f... | 644 | valid | 971870 (2026-10-17T14:03:42Z) | 2026-10-17T13:49:14Z (DigiCert, Inc.) |
| 2026/10/17/152102Z | e8b273cde45d... | 645 | valid | 971884 (2026-10-17T16:55:58Z) | 2026-10-17T15:21:03Z (DigiCert, Inc.) |
| 2026/10/17/152800Z | 0c7b486595cf... | 646 | valid | 971884 (2026-10-17T16:55:58Z) | 2026-10-17T15:28:01Z (DigiCert, Inc.) |
| 2026/10/17/153234Z | 8b3a06530548... | 647 | valid | 971884 (2026-10-17T16:55:58Z) | 2026-10-17T15:32:35Z (DigiCert, Inc.) |
| 2026/10/17/155317Z | 7c56ccb22e8e... | 648 | valid | 971884 (2026-10-17T16:55:58Z) | 2026-10-17T15:53:18Z (DigiCert, Inc.) |
| 2026/10/17/160404Z | 0ca6b5f7c4e9... | 649 | valid | 971884 (2026-10-17T16:55:58Z) | 2026-10-17T16:04:05Z (DigiCert, Inc.) |
| 2026/10/17/160703Z | 8dd8b59e19cc... | 650 | valid | 971884 (2026-10-17T16:55:58Z) | 2026-10-17T16:07:04Z (DigiCert, Inc.) |
| 2026/10/17/161244Z | 7ca1b6f12177... | 651 | valid | 971885 (2026-10-17T16:54:57Z) | 2026-10-17T16:12:45Z (DigiCert, Inc.) |
| 2026/10/17/182238Z | 3f0de2b26432... | 652 | valid | 971901 (2026-10-17T19:55:21Z) | 2026-10-17T18:22:39Z (DigiCert, Inc.) |
| 2026/10/17/191225Z | bbdc2b9025f9... | 653 | valid | 971901 (2026-10-17T19:55:21Z) | 2026-10-17T19:12:27Z (DigiCert, Inc.) |
| 2026/10/17/194259Z | cd05d16fd226... | 655 | valid | 971902 (2026-10-17T20:02:55Z) | 2026-10-17T19:43:01Z (DigiCert, Inc.) |
| 2026/10/17/195058Z | ff9362770a4f... | 660 | valid | 971902 (2026-10-17T20:02:55Z) | 2026-10-17T19:51:00Z (DigiCert, Inc.) |
| 2026/10/17/195437Z | 1e84dc098adc... | 663 | valid | 971902 (2026-10-17T20:02:55Z) | 2026-10-17T19:54:38Z (DigiCert, Inc.) |
| 2026/10/17/200715Z | 64fff1bd3071... | 669 | valid | 971906 (2026-10-17T20:45:01Z) | 2026-10-17T20:07:16Z (DigiCert, Inc.) |
| 2026/10/17/201032Z | 2b21d61a3115... | 673 | valid | 971906 (2026-10-17T20:45:01Z) | 2026-10-17T20:10:34Z (DigiCert, Inc.) |
| 2026/10/17/201535Z | 18563b3d2106... | 678 | valid | 971906 (2026-10-17T20:45:01Z) | 2026-10-17T20:15:37Z (DigiCert, Inc.) |
| 2026/10/17/201829Z | 8a43c7ec7441... | 680 | valid | 971906 (2026-10-17T20:45:01Z) | 2026-10-17T20:18:31Z (DigiCert, Inc.) |
| 2026/10/17/201941Z | 646bc281d9dc... | 685 | valid | 971906 (2026-10-17T20:45:01Z) | 2026-10-17T20:19:42Z (DigiCert, Inc.) |
| 2026/10/17/202232Z | 22024fde1bb0... | 689 | valid | 971906 (2026-10-17T20:45:01Z) | 2026-10-17T20:22:34Z (DigiCert, Inc.) |
| 2026/10/17/202900Z | 26f9fc28a4c1... | 692 | valid | 971906 (2026-10-17T20:45:01Z) | 2026-10-17T20:29:01Z (DigiCert, Inc.) |
| 2026/10/17/203225Z | a27b8923b4ed... | 694 | valid | 971906 (2026-10-17T20:45:01Z) | 2026-10-17T20:32:26Z (DigiCert, Inc.) |
| 2026/10/17/203313Z | 82765fcb6ec8... | 695 | valid | 971906 (2026-10-17T20:45:01Z) | 2026-10-17T20:33:15Z (DigiCert, Inc.) |
| 2026/10/17/203711Z | f703303da434... | 697 | valid | 971906 (2026-10-17T20:45:01Z) | 2026-10-17T20:37:14Z (DigiCert, Inc.) |
| 2026/10/17/204017Z | 0e953d6abbb8... | 699 | valid | 971910 (2026-10-17T22:19:38Z) | 2026-10-17T20:40:19Z (DigiCert, Inc.) |
| 2026/10/17/204443Z | 0b64934ef295... | 701 | valid | 971910 (2026-10-17T22:19:38Z) | 2026-10-17T20:44:45Z (DigiCert, Inc.) |
| 2026/10/17/204712Z | 3a130c9809ee... | 702 | valid | 971910 (2026-10-17T22:19:38Z) | 2026-10-17T20:47:13Z (DigiCert, Inc.) |
| 2026/10/17/205021Z | 0f3a68777c04... | 704 | valid | 971910 (2026-10-17T22:19:38Z) | 2026-10-17T20:50:22Z (DigiCert, Inc.) |
| 2026/10/17/205529Z | 20c88c496bf2... | 705 | valid | 971910 (2026-10-17T22:19:38Z) | 2026-10-17T20:55:31Z (DigiCert, Inc.) |
| 2026/10/17/210303Z | f3c9d14c2bcc... | 707 | valid | 971910 (2026-10-17T22:19:38Z) | 2026-10-17T21:03:04Z (DigiCert, Inc.) |
| 2026/10/17/211735Z | 3a9105e7e613... | 709 | valid | 971910 (2026-10-17T22:19:38Z) | 2026-10-17T21:17:37Z (DigiCert, Inc.) |
| 2026/10/17/222751Z | 5cb12bcfa516... | 724 | valid | 971914 (2026-10-17T23:15:22Z) | 2026-10-17T22:27:52Z (DigiCert, Inc.) |
| 2026/10/17/230555Z | 70cfc6da4ce1... | 731 | valid | 971914 (2026-10-17T23:15:22Z) | 2026-10-17T23:05:56Z (DigiCert, Inc.) |
| 2026/10/18/000107Z | 2422a3559368... | 736 | valid | 971922 (2026-10-18T00:27:47Z) | 2026-10-18T00:01:09Z (DigiCert, Inc.) |
| 2026/10/18/000656Z | 659066641b43... | 743 | valid | 971922 (2026-10-18T00:27:47Z) | 2026-10-18T00:06:57Z (DigiCert, Inc.) |
| 2026/10/18/001521Z | d505f7143add... | 745 | valid | 971922 (2026-10-18T00:27:47Z) | 2026-10-18T00:15:23Z (DigiCert, Inc.) |
| 2026/10/18/011339Z | 9725cebaa3ef... | 749 | valid | 971932 (2026-10-18T02:34:32Z) | 2026-10-18T01:13:40Z (DigiCert, Inc.) |
| 2026/10/18/031348Z | 4bc15eaaca3f... | 764 | valid | 971941 (2026-10-18T03:45:01Z) | 2026-10-18T03:13:49Z (DigiCert, Inc.) |
| 2026/10/18/041240Z | 44c5f60d3e38... | 768 | valid | 971945 (2026-10-18T04:29:48Z) | 2026-10-18T04:12:42Z (DigiCert, Inc.) |
| 2026/10/18/053052Z | c87ad8edebd3... | 769 | valid | 971954 (2026-10-18T06:41:39Z) | 2026-10-18T05:30:53Z (DigiCert, Inc.) |
| 2026/10/18/060452Z | e8852443a8fd... | 770 | valid | 971954 (2026-10-18T06:41:39Z) | 2026-10-18T06:04:53Z (DigiCert, Inc.) |
| 2026/10/18/112443Z | 13f576ce12f9... | 779 | valid | 971987 (2026-10-18T11:37:39Z) | 2026-10-18T11:24:45Z (DigiCert, Inc.) |
| 2026/10/18/184352Z | 5a65cec37976... | 791 | valid | 972039 (2026-10-18T19:07:21Z) | 2026-10-18T18:43:55Z (DigiCert, Inc.) |
| 2026/10/18/213628Z | a35f11313152... | 795 | valid | 972061 (2026-10-18T21:37:52Z) | 2026-10-18T21:36:30Z (DigiCert, Inc.) |
| 2026/10/19/105743Z | 1728440daf2d... | 802 | valid | 972137 (2026-10-19T11:17:20Z) | 2026-10-19T10:57:45Z (DigiCert, Inc.) |
| 2026/10/19/173528Z | fdea75d0fae6... | 809 | valid | 972187 (2026-10-19T17:49:13Z) | 2026-10-19T17:35:30Z (DigiCert, Inc.) |
| 2026/10/19/222954Z | 09b4b4349251... | 811 | valid | 972220 (2026-10-19T23:00:20Z) | 2026-10-19T22:29:56Z (DigiCert, Inc.) |
| 2026/10/19/231156Z | 3e1b20c6277f... | 831 | valid | 972226 (2026-10-19T23:41:31Z) | 2026-10-19T23:11:57Z (DigiCert, Inc.) |
| 2026/10/19/231244Z | 99b872db5f18... | 832 | valid | 972227 (2026-10-19T23:42:01Z) | 2026-10-19T23:12:45Z (DigiCert, Inc.) |
| 2026/10/19/231613Z | 75c5b39d703a... | 835 | valid | 972227 (2026-10-19T23:42:01Z) | 2026-10-19T23:16:17Z (DigiCert, Inc.) |
| 2026/10/19/231925Z | 947aeac1106a... | 837 | valid | 972227 (2026-10-19T23:42:01Z) | 2026-10-19T23:19:27Z (DigiCert, Inc.) |
| 2026/10/19/232236Z | f83467ab2175... | 839 | valid | 972227 (2026-10-19T23:42:01Z) | 2026-10-19T23:22:37Z (DigiCert, Inc.) |
| 2026/10/19/232522Z | 91758f4d33b7... | 844 | valid | 972227 (2026-10-19T23:42:01Z) | 2026-10-19T23:25:23Z (DigiCert, Inc.) |
| 2026/10/19/233007Z | 369357c95622... | 845 | valid | 972227 (2026-10-19T23:42:01Z) | 2026-10-19T23:30:10Z (DigiCert, Inc.) |
| 2026/10/19/233145Z | f7667e7eb5f8... | 846 | valid | 972227 (2026-10-19T23:42:01Z) | 2026-10-19T23:31:50Z (DigiCert, Inc.) |
| 2026/10/19/233751Z | bb9397403587... | 850 | valid | 972227 (2026-10-19T23:42:01Z) | 2026-10-19T23:37:52Z (DigiCert, Inc.) |
| 2026/10/19/234227Z | 42602c7db867... | 854 | valid | 972228 (2026-10-19T23:43:48Z) | 2026-10-19T23:42:29Z (DigiCert, Inc.) |
| 2026/10/19/234658Z | 643793a17c6a... | 855 | valid | 972230 (2026-10-19T23:55:28Z) | 2026-10-19T23:47:01Z (DigiCert, Inc.) |
| 2026/10/19/235613Z | d960782325ca... | 856 | valid | 972232 (2026-10-20T00:05:53Z) | 2026-10-19T23:56:15Z (DigiCert, Inc.) |
| 2026/10/20/000055Z | 988b7d506957... | 858 | valid | 972233 (2026-10-20T00:27:10Z) | 2026-10-20T00:00:56Z (DigiCert, Inc.) |
| 2026/10/20/000821Z | 133471a89d57... | 862 | valid | 972234 (2026-10-20T00:38:03Z) | 2026-10-20T00:08:23Z (DigiCert, Inc.) |
| 2026/10/20/001713Z | 29f310b15340... | 865 | valid | 972234 (2026-10-20T00:38:03Z) | 2026-10-20T00:17:14Z (DigiCert, Inc.) |
| 2026/10/20/001801Z | 0e6c045e206b... | 866 | valid | 972234 (2026-10-20T00:38:03Z) | 2026-10-20T00:18:03Z (DigiCert, Inc.) |
| 2026/10/20/002212Z | ccbcffed81c9... | 867 | valid | 972234 (2026-10-20T00:38:03Z) | 2026-10-20T00:22:13Z (DigiCert, Inc.) |
| 2026/10/20/002442Z | 6962bd86f6f3... | 869 | valid | 972234 (2026-10-20T00:38:03Z) | 2026-10-20T00:24:44Z (DigiCert, Inc.) |
| 2026/10/20/003445Z | a97e33623b75... | 872 | valid | 972237 (2026-10-20T01:36:51Z) | 2026-10-20T00:34:46Z (DigiCert, Inc.) |
| 2026/10/20/003815Z | fe0c94ef7b4e... | 873 | valid | 972237 (2026-10-20T01:36:51Z) | 2026-10-20T00:38:20Z (DigiCert, Inc.) |
| 2026/10/20/004257Z | e247796037e5... | 874 | valid | 972237 (2026-10-20T01:36:51Z) | 2026-10-20T00:42:59Z (DigiCert, Inc.) |
| 2026/10/20/004609Z | 254d378a1964... | 876 | valid | 972237 (2026-10-20T01:36:51Z) | 2026-10-20T00:46:10Z (DigiCert, Inc.) |
| 2026/10/20/004741Z | e875259f29b0... | 876 | valid | 972237 (2026-10-20T01:36:51Z) | 2026-10-20T00:47:43Z (DigiCert, Inc.) |
| 2026/10/20/005158Z | 22d53a154f99... | 878 | valid | 972237 (2026-10-20T01:36:51Z) | 2026-10-20T00:51:59Z (DigiCert, Inc.) |
| 2026/10/20/015613Z | f640441a357d... | 881 | valid | 972242 (2026-10-20T01:59:52Z) | 2026-10-20T01:56:15Z (DigiCert, Inc.) |
| 2026/10/20/074549Z | a8ac564ac833... | 890 | valid | 972288 (2026-10-20T07:53:24Z) | 2026-10-20T07:45:50Z (DigiCert, Inc.) |
| 2026/10/20/124432Z | db22f7700b7e... | 913 | valid | 972330 (2026-10-20T12:56:30Z) | 2026-10-20T12:44:34Z (DigiCert, Inc.) |
| 2026/10/20/124948Z | b439fb39f64b... | 914 | valid | 972331 (2026-10-20T13:08:09Z) | 2026-10-20T12:49:49Z (DigiCert, Inc.) |
| 2026/10/20/125427Z | 3a8cf0915807... | 915 | valid | 972331 (2026-10-20T13:08:09Z) | 2026-10-20T12:54:29Z (DigiCert, Inc.) |
| 2026/10/20/130442Z | ffe30b7535a9... | 915 | valid | 972334 (2026-10-20T13:55:20Z) | 2026-10-20T13:04:43Z (DigiCert, Inc.) |
| 2026/10/20/154305Z | 3a41a6eaca3c... | 929 | valid | 972354 (2026-10-20T16:40:46Z) | 2026-10-20T15:43:06Z (DigiCert, Inc.) |
| 2026/10/20/154459Z | 7f1f8e8983cb... | 930 | valid | 972354 (2026-10-20T16:40:46Z) | 2026-10-20T15:45:03Z (DigiCert, Inc.) |
| 2026/10/20/154755Z | 7a64a0c61c6c... | 932 | valid | 972354 (2026-10-20T16:40:46Z) | 2026-10-20T15:47:57Z (DigiCert, Inc.) |
| 2026/10/20/155118Z | b9b14824928e... | 935 | valid | 972354 (2026-10-20T16:40:46Z) | 2026-10-20T15:51:19Z (DigiCert, Inc.) |
| 2026/10/20/155325Z | c67fc2ae2876... | 937 | valid | 972354 (2026-10-20T16:40:46Z) | 2026-10-20T15:53:27Z (DigiCert, Inc.) |
| 2026/10/20/160024Z | c99393fae7f7... | 943 | valid | 972354 (2026-10-20T16:40:46Z) | 2026-10-20T16:00:26Z (DigiCert, Inc.) |
| 2026/10/20/160316Z | c12b5828e470... | 946 | valid | 972354 (2026-10-20T16:40:46Z) | 2026-10-20T16:03:17Z (DigiCert, Inc.) |
| 2026/10/20/160902Z | 96714e6d8f61... | 948 | valid | 972354 (2026-10-20T16:40:46Z) | 2026-10-20T16:09:04Z (DigiCert, Inc.) |
| 2026/10/20/162022Z | 212be186ddac... | 955 | valid | 972354 (2026-10-20T16:40:46Z) | 2026-10-20T16:20:23Z (DigiCert, Inc.) |
| 2026/10/20/163404Z | e5f7b4a59204... | 1117 | valid | 972354 (2026-10-20T16:40:46Z) | 2026-10-20T16:34:05Z (DigiCert, Inc.) |
| 2026/10/20/183311Z | f5364b64ddf6... | 1120 | valid | 972369 (2026-10-20T19:31:27Z) | 2026-10-20T18:33:12Z (DigiCert, Inc.) |
| 2026/10/22/060637Z | d5c77a0cbe39... | 1123 | valid | 972585 (2026-10-22T07:32:36Z) | 2026-10-22T06:06:40Z (DigiCert, Inc.) |
| 2026/10/22/060849Z | ef13e8237c93... | 1124 | valid | 972585 (2026-10-22T07:32:36Z) | 2026-10-22T06:08:51Z (DigiCert, Inc.) |
| 2026/10/22/061646Z | c34869ad1e5d... | 1130 | valid | 972585 (2026-10-22T07:32:36Z) | 2026-10-22T06:16:48Z (DigiCert, Inc.) |
| 2026/10/22/062131Z | d19847b67724... | 1133 | valid | 972585 (2026-10-22T07:32:36Z) | 2026-10-22T06:21:33Z (DigiCert, Inc.) |
| 2026/10/22/063555Z | 5526b95ce755... | 1136 | valid | 972585 (2026-10-22T07:32:36Z) | 2026-10-22T06:35:57Z (DigiCert, Inc.) |
| 2026/10/22/063959Z | 26eba7b161d1... | 1137 | valid | 972585 (2026-10-22T07:32:36Z) | 2026-10-22T06:40:01Z (DigiCert, Inc.) |
| 2026/10/22/064749Z | 4f049142277e... | 1138 | valid | 972585 (2026-10-22T07:32:36Z) | 2026-10-22T06:47:51Z (DigiCert, Inc.) |
| 2026/10/22/065209Z | 1be20c3a04b4... | 1140 | valid | 972585 (2026-10-22T07:32:36Z) | 2026-10-22T06:52:10Z (DigiCert, Inc.) |
| 2026/10/22/074542Z | 3138ffc01783... | 1143 | valid | 972587 (2026-10-22T08:00:28Z) | 2026-10-22T07:45:44Z (DigiCert, Inc.) |
| 2026/10/23/074334Z | 8de067486276... | 1146 | valid | 972735 (2026-10-23T07:50:49Z) | 2026-10-23T07:43:41Z (DigiCert, Inc.) |
| 2026/10/23/183027Z | 3b343215bd37... | 1149 | valid | 972817 (2026-10-23T18:40:36Z) | 2026-10-23T18:30:28Z (DigiCert, Inc.) |
| 2026/10/24/060127Z | 6438b72dd205... | 1150 | valid | 972890 (2026-10-24T06:02:00Z) | 2026-10-24T06:01:29Z (DigiCert, Inc.) |
| 2026/10/24/111812Z | 3ad3a440696f... | 1152 | valid | 972916 (2026-10-24T11:29:40Z) | 2026-10-24T11:18:14Z (DigiCert, Inc.) |
| 2026/10/28/131457Z | ac46e69d3d03... | 1153 | valid | 973558 (2026-10-28T13:26:41Z) | 2026-10-28T13:14:58Z (DigiCert, Inc.) |
| 2026/10/30/205431Z | a917a3d6ce18... | 1155 | valid | 973878 (2026-10-30T21:17:11Z) | 2026-10-30T20:54:32Z (DigiCert, Inc.) |
| 2026/10/30/212242Z | bb9a73558216... | 1156 | valid | 973881 (2026-10-30T21:30:42Z) | 2026-10-30T21:22:44Z (DigiCert, Inc.) |
| 2026/10/30/212902Z | 4181f853333f... | 1158 | valid | 973883 (2026-10-30T21:37:27Z) | 2026-10-30T21:29:04Z (DigiCert, Inc.) |
| 2026/10/30/213235Z | d31a27b3b611... | 1162 | valid | 973883 (2026-10-30T21:37:27Z) | 2026-10-30T21:32:36Z (DigiCert, Inc.) |
| 2026/10/30/213805Z | e202b161adc1... | 1166 | valid | 973884 (2026-10-30T21:51:03Z) | 2026-10-30T21:38:07Z (DigiCert, Inc.) |
| 2026/10/31/005319Z | b0d79c0cc948... | 1168 | valid | 973901 (2026-10-31T01:10:00Z) | 2026-10-31T00:53:23Z (DigiCert, Inc.) |
| 2026/10/31/123534Z | c4bdbb9d578a... | 1229 | valid | 973981 (2026-10-31T14:09:34Z) | 2026-10-31T12:35:36Z (DigiCert, Inc.) |
| 2026/10/31/130307Z | 453e3013bdbb... | 1230 | valid | 973981 (2026-10-31T14:09:34Z) | 2026-10-31T13:03:08Z (DigiCert, Inc.) |
| 2026/10/31/131753Z | 0e2152adaa88... | 1233 | valid | 973981 (2026-10-31T14:09:34Z) | 2026-10-31T13:17:54Z (DigiCert, Inc.) |
| 2026/10/31/132628Z | ad6477e09675... | 1234 | valid | 973981 (2026-10-31T14:09:34Z) | 2026-10-31T13:26:30Z (DigiCert, Inc.) |
| 2026/10/31/133011Z | 0feafde5d655... | 1236 | valid | 973981 (2026-10-31T14:09:34Z) | 2026-10-31T13:30:13Z (DigiCert, Inc.) |
| 2026/10/31/145141Z | bbc371265629... | 1237 | valid | 973986 (2026-10-31T15:00:44Z) | 2026-10-31T14:51:42Z (DigiCert, Inc.) |
| 2026/10/31/145247Z | c589718b13e1... | 1238 | valid | 973986 (2026-10-31T15:00:44Z) | 2026-10-31T14:52:49Z (DigiCert, Inc.) |
| 2026/10/31/145423Z | 2d2cd041598e... | 1240 | valid | 973987 (2026-10-31T15:05:13Z) | 2026-10-31T14:54:25Z (DigiCert, Inc.) |
| 2026/10/31/145722Z | a04e0ad57702... | 1244 | valid | 973987 (2026-10-31T15:05:13Z) | 2026-10-31T14:57:24Z (DigiCert, Inc.) |
| 2026/10/31/150301Z | 0191d63b5e0b... | 1246 | valid | 973987 (2026-10-31T15:05:13Z) | 2026-10-31T15:03:03Z (DigiCert, Inc.) |
| 2026/10/31/150403Z | 6e5217eac215... | 1247 | valid | 973988 (2026-10-31T15:07:44Z) | 2026-10-31T15:04:05Z (DigiCert, Inc.) |
| 2026/10/31/160300Z | 0b2b6fb6a02a... | 1249 | valid | 974000 (2026-10-31T17:12:39Z) | 2026-10-31T16:03:02Z (DigiCert, Inc.) |
| 2026/10/31/180259Z | 1b986176fdf2... | 1267 | valid | 974006 (2026-10-31T18:29:40Z) | 2026-10-31T18:03:01Z (DigiCert, Inc.) |
| 2026/10/31/183932Z | 1c21bc5011d4... | 1274 | valid | 974011 (2026-10-31T19:21:53Z) | 2026-10-31T18:39:34Z (DigiCert, Inc.) |
| 2026/10/31/190258Z | 3e6cf32b8888... | 1275 | valid | 974011 (2026-10-31T19:21:53Z) | 2026-10-31T19:03:00Z (DigiCert, Inc.) |
| 2026/10/31/200305Z | 40f606040b95... | 1277 | valid | 974021 (2026-10-31T20:19:39Z) | 2026-10-31T20:03:12Z (DigiCert, Inc.) |
| 2026/11/01/002331Z | 80f2ec16c0fe... | 1297 | valid | 974047 (2026-11-01T00:42:41Z) | 2026-11-01T00:23:32Z (DigiCert, Inc.) |
| 2026/11/01/002902Z | a4d3233455f9... | 1302 | valid | 974047 (2026-11-01T00:42:41Z) | 2026-11-01T00:29:04Z (DigiCert, Inc.) |
| 2026/11/01/003906Z | 4a0ce83a2d62... | 1307 | valid | 974047 (2026-11-01T00:42:41Z) | 2026-11-01T00:39:07Z (DigiCert, Inc.) |
| 2026/11/01/010309Z | d780e0cb9448... | 1312 | valid | 974053 (2026-11-01T01:18:50Z) | 2026-11-01T01:03:11Z (DigiCert, Inc.) |
| 2026/11/01/020300Z | 5e6ebf391a4d... | 1313 | valid | 974062 (2026-11-01T02:09:41Z) | 2026-11-01T02:03:02Z (DigiCert, Inc.) |
| 2026/11/01/055735Z | 9c6f5aa7cac1... | 1314 | valid | 974089 (2026-11-01T06:18:38Z) | 2026-11-01T05:57:37Z (DigiCert, Inc.) |
| 2026/11/01/070303Z | 50da88a9865d... | 1318 | valid | 974097 (2026-11-01T07:15:30Z) | 2026-11-01T07:03:05Z (DigiCert, Inc.) |
| 2026/11/01/080300Z | 19e0e8e0fcd1... | 1319 | valid | 974103 (2026-11-01T08:28:17Z) | 2026-11-01T08:03:01Z (DigiCert, Inc.) |
| 2026/11/02/070307Z | 0339d89903b2... | 1319 | valid | 974227 (2026-11-02T07:14:24Z) | 2026-11-02T07:03:08Z (DigiCert, Inc.) |
| 2026/11/02/140306Z | 841d27fb339f... | 1320 | valid | 974267 (2026-11-02T14:37:36Z) | 2026-11-02T14:03:07Z (DigiCert, Inc.) |
| 2026/11/03/060301Z | 448358977c2a... | 1321 | valid | 974359 (2026-11-03T06:09:23Z) | 2026-11-03T06:03:02Z (DigiCert, Inc.) |
| 2026/11/03/140303Z | 4fe4f15354ab... | 1322 | valid | 974395 (2026-11-03T14:32:56Z) | 2026-11-03T14:03:05Z (DigiCert, Inc.) |
| 2026/11/03/150310Z | 40b61f4041b9... | 1323 | valid | 974402 (2026-11-03T15:48:53Z) | 2026-11-03T15:03:11Z (DigiCert, Inc.) |
| 2026/11/03/160308Z | 47bc525f4880... | 1324 | valid | 974412 (2026-11-03T17:00:45Z) | 2026-11-03T16:03:09Z (DigiCert, Inc.) |
| 2026/11/03/190428Z | 7d5d1d773160... | 1329 | valid | 974430 (2026-11-03T19:47:14Z) | 2026-11-03T19:04:29Z (DigiCert, Inc.) |
| 2026/11/03/203520Z | 17a523dd6286... | 1454 | valid | 974441 (2026-11-03T21:28:20Z) | 2026-11-03T20:35:22Z (DigiCert, Inc.) |
| 2026/11/03/203924Z | 10e832a74bc2... | 1461 | valid | 974441 (2026-11-03T21:28:20Z) | 2026-11-03T20:39:25Z (DigiCert, Inc.) |
| 2026/11/03/204445Z | 2e24a7d6b6a0... | 1463 | valid | 974441 (2026-11-03T21:28:20Z) | 2026-11-03T20:44:46Z (DigiCert, Inc.) |
| 2026/11/03/204948Z | 168ecbd79c37... | 1466 | valid | 974441 (2026-11-03T21:28:20Z) | 2026-11-03T20:49:49Z (DigiCert, Inc.) |
| 2026/11/03/210329Z | 51210f984920... | 1471 | valid | 974441 (2026-11-03T21:28:20Z) | 2026-11-03T21:03:30Z (DigiCert, Inc.) |
| 2026/11/03/220348Z | 0c0c8a1f76fe... | 1505 | valid | 974448 (2026-11-03T22:36:36Z) | 2026-11-03T22:03:51Z (DigiCert, Inc.) |
| 2026/11/03/234302Z | a29a053dfba0... | 1508 | valid | 974456 (2026-11-03T23:52:20Z) | 2026-11-03T23:43:04Z (DigiCert, Inc.) |
| 2026/11/04/064318Z | 8729272d0dd6... | 1512 | valid | 974500 (2026-11-04T06:49:47Z) | 2026-11-04T06:43:20Z (DigiCert, Inc.) |
| 2026/11/05/020315Z | c96b764b7033... | 1514 | valid | 974615 (2026-11-05T03:00:14Z) | 2026-11-05T02:03:17Z (DigiCert, Inc.) |
| 2026/11/05/070309Z | 4556f32d23be... | 1519 | valid | 974637 (2026-11-05T07:25:03Z) | 2026-11-05T07:03:10Z (DigiCert, Inc.) |
| 2026/11/06/070321Z | faf8014ef746... | 1520 | valid | 974775 (2026-11-06T07:17:33Z) | 2026-11-06T07:03:22Z (DigiCert, Inc.) |
| 2026/11/07/060303Z | 4ef15286231e... | 1522 | valid | 974901 (2026-11-07T06:23:16Z) | 2026-11-07T06:03:05Z (DigiCert, Inc.) |
| 2026/11/07/070306Z | bfcbf9137462... | 1524 | valid | 974909 (2026-11-07T08:16:17Z) | 2026-11-07T07:03:08Z (DigiCert, Inc.) |
| 2026/11/08/062105Z | 4aae0287682a... | 1525 | valid | 975032 (2026-11-08T06:41:43Z) | 2026-11-08T06:21:08Z (DigiCert, Inc.) |
| 2026/11/08/161157Z | 0fed235598f3... | 1527 | valid | 975079 (2026-11-08T16:45:57Z) | 2026-11-08T16:11:58Z (DigiCert, Inc.) |
| 2026/11/08/161816Z | 8a8036f9fe15... | 1530 | valid | 975079 (2026-11-08T16:45:57Z) | 2026-11-08T16:18:18Z (DigiCert, Inc.) |
| 2026/11/08/161926Z | 7a9a09bdab1c... | 1531 | valid | 975079 (2026-11-08T16:45:57Z) | 2026-11-08T16:19:28Z (DigiCert, Inc.) |
| 2026/11/08/162109Z | e65018ed96da... | 1532 | valid | 975079 (2026-11-08T16:45:57Z) | 2026-11-08T16:21:11Z (DigiCert, Inc.) |
| 2026/11/08/162223Z | 285bc79b84c8... | 1533 | valid | 975079 (2026-11-08T16:45:57Z) | 2026-11-08T16:22:25Z (DigiCert, Inc.) |
| 2026/11/08/163134Z | fd1c9325ba4c... | 1543 | valid | 975079 (2026-11-08T16:45:57Z) | 2026-11-08T16:31:36Z (DigiCert, Inc.) |
| 2026/11/08/170315Z | 2abf160e3e6e... | 1560 | valid | 975084 (2026-11-08T17:40:20Z) | 2026-11-08T17:03:16Z (DigiCert, Inc.) |
| 2026/11/08/180312Z | d2a4cd1cb336... | 1567 | valid | 975088 (2026-11-08T18:41:45Z) | 2026-11-08T18:03:13Z (DigiCert, Inc.) |
| 2026/11/08/220313Z | 21401d4b28b0... | 1568 | valid | 975108 (2026-11-08T23:06:15Z) | 2026-11-08T22:03:14Z (DigiCert, Inc.) |
| 2026/11/09/060313Z | 1c8b75e45f44... | 1566 | valid | 975142 (2026-11-09T07:02:02Z) | 2026-11-09T06:03:15Z (DigiCert, Inc.) |
| 2026/11/09/070308Z | 5552cd8b82ed... | 1580 | valid | 975147 (2026-11-09T08:04:48Z) | 2026-11-09T07:03:09Z (DigiCert, Inc.) |
| 2026/11/10/070321Z | 147f41ff6829... | 1585 | valid | 975278 (2026-11-10T08:17:46Z) | 2026-11-10T07:03:22Z (DigiCert, Inc.) |
| 2026/11/10/080331Z | d4bf7f2f7543... | 1587 | valid | 975278 (2026-11-10T08:17:46Z) | 2026-11-10T08:03:32Z (DigiCert, Inc.) |
| 2026/11/11/070309Z | a6378f560397... | 1589 | valid | 975405 (2026-11-11T07:21:41Z) | 2026-11-11T07:03:11Z (DigiCert, Inc.) |
| 2026/11/12/070307Z | 92baf3940aaa... | 1590 | valid | 975532 (2026-11-12T08:26:27Z) | 2026-11-12T07:03:09Z (DigiCert, Inc.) |
| 2026/11/12/190312Z | fde830108e97... | 1592 | valid | 975587 (2026-11-12T19:39:20Z) | 2026-11-12T19:03:14Z (DigiCert, Inc.) |
| 2026/11/12/200306Z | 535a36d96362... | 1594 | valid | 975596 (2026-11-12T21:21:24Z) | 2026-11-12T20:03:08Z (DigiCert, Inc.) |
| 2026/11/13/010316Z | 65ffb74d6887... | 1595 | valid | 975619 (2026-11-13T02:29:54Z) | 2026-11-13T01:03:17Z (DigiCert, Inc.) |
| 2026/11/13/015817Z | f31ff693d8fb... | 1598 | valid | 975619 (2026-11-13T02:29:54Z) | 2026-11-13T01:58:19Z (DigiCert, Inc.) |
| 2026/11/13/070306Z | 0ebcd908eb80... | 1599 | valid | 975641 (2026-11-13T07:25:27Z) | 2026-11-13T07:03:07Z (DigiCert, Inc.) |
| 2026/11/13/122626Z | c211f5491877... | 1602 | valid | 975676 (2026-11-13T13:20:00Z) | 2026-11-13T12:26:28Z (DigiCert, Inc.) |
| 2026/11/13/130315Z | 4b71de428e64... | 1714 | valid | 975676 (2026-11-13T13:20:00Z) | 2026-11-13T13:03:17Z (DigiCert, Inc.) |
| 2026/11/13/170323Z | 758e5fd3b505... | 1715 | valid | 975705 (2026-11-13T19:43:41Z) | 2026-11-13T17:03:25Z (DigiCert, Inc.) |
| 2026/11/13/200310Z | abdaae61bb3f... | 1715 | valid | 975709 (2026-11-13T20:32:30Z) | 2026-11-13T20:03:11Z (DigiCert, Inc.) |
| 2026/11/14/060322Z | 9c1563ab8974... | 1717 | valid | 975752 (2026-11-14T06:32:32Z) | 2026-11-14T06:03:24Z (DigiCert, Inc.) |
| 2026/11/14/064540Z | 7558292d5e77... | 1718 | valid | 975755 (2026-11-14T07:06:55Z) | 2026-11-14T06:45:45Z (DigiCert, Inc.) |
| 2026/11/14/100312Z | d4fb5b6e3223... | 1719 | valid | 975784 (2026-11-14T11:00:41Z) | 2026-11-14T10:03:13Z (DigiCert, Inc.) |
| 2026/11/15/070312Z | 5305e3069918... | 1720 | valid | 975924 (2026-11-15T08:01:48Z) | 2026-11-15T07:03:14Z (DigiCert, Inc.) |
| 2026/11/16/010313Z | 72623bd25d6c... | 1713 | valid | 976044 (2026-11-16T01:17:19Z) | 2026-11-16T01:03:14Z (DigiCert, Inc.) |
| 2026/11/16/020321Z | 5305e3069918... | 1720 | valid | 976055 (2026-11-16T02:27:06Z) | 2026-11-16T02:03:23Z (DigiCert, Inc.) |
| 2026/11/16/060226Z | bb24c44483d1... | 1721 | valid | 976085 (2026-11-16T06:25:38Z) | 2026-11-16T06:02:27Z (DigiCert, Inc.) |
| 2026/11/16/070315Z | cf470f3a3af2... | 1723 | valid | 976094 (2026-11-16T07:50:20Z) | 2026-11-16T07:03:17Z (DigiCert, Inc.) |
| 2026/11/17/060221Z | 7e3b7bd26a69... | 1724 | valid | 976238 (2026-11-17T06:11:07Z) | 2026-11-17T06:02:22Z (DigiCert, Inc.) |
| 2026/11/17/070312Z | 910c7d6e2014... | 1726 | valid | 976246 (2026-11-17T07:56:28Z) | 2026-11-17T07:03:14Z (DigiCert, Inc.) |
| 2026/11/18/070323Z | e033210a76fa... | 1727 | valid | 976397 (2026-11-18T07:23:40Z) | 2026-11-18T07:03:24Z (DigiCert, Inc.) |
| 2026/11/19/060333Z | fd77b773e6d9... | 1728 | valid | 976541 (2026-11-19T06:15:38Z) | 2026-11-19T06:03:35Z (DigiCert, Inc.) |
| 2026/11/20/060319Z | 39f4cf186f87... | 1729 | valid | 976695 (2026-11-20T06:17:54Z) | 2026-11-20T06:03:20Z (DigiCert, Inc.) |
| 2026/11/21/060323Z | dabb9ea862db... | 1730 | valid | 976865 (2026-11-21T07:01:27Z) | 2026-11-21T06:03:25Z (DigiCert, Inc.) |
| 2026/11/22/060319Z | f4574f3a552c... | 1731 | valid | 977014 (2026-11-22T06:45:42Z) | 2026-11-22T06:03:24Z (DigiCert, Inc.) |
| 2026/11/23/060317Z | 48b91beca921... | 1732 | valid | 977158 (2026-11-23T06:17:20Z) | 2026-11-23T06:03:19Z (DigiCert, Inc.) |
| 2026/11/24/060325Z | 7a487833440d... | 1733 | valid | 977331 (2026-11-24T06:11:47Z) | 2026-11-24T06:03:27Z (DigiCert, Inc.) |
| 2026/11/25/060322Z | df12a91312be... | 1734 | valid | 977475 (2026-11-25T06:21:42Z) | 2026-11-25T06:03:23Z (DigiCert, Inc.) |
| 2026/11/26/060310Z | 1e22515e52a2... | 1735 | valid | 977638 (2026-11-26T06:29:51Z) | 2026-11-26T06:03:11Z (DigiCert, Inc.) |
| 2026/11/27/060313Z | 575f9be6c861... | 1736 | valid | 977769 (2026-11-27T06:17:25Z) | 2026-11-27T06:03:14Z (DigiCert, Inc.) |
| 2026/11/28/060317Z | eae3dbc0eca5... | 1737 | valid | 977908 (2026-11-28T06:16:43Z) | 2026-11-28T06:03:18Z (DigiCert, Inc.) |
| 2026/11/29/060314Z | 508539fb45a1... | 1738 | valid | 978031 (2026-11-29T06:21:48Z) | 2026-11-29T06:03:16Z (DigiCert, Inc.) |
| 2026/11/30/060323Z | aae9035b910f... | 1739 | valid | 978162 (2026-11-30T06:23:45Z) | 2026-11-30T06:03:25Z (DigiCert, Inc.) |
| 2026/12/01/060314Z | 687ae00c3128... | 1740 | valid | 978289 (2026-12-01T06:25:41Z) | 2026-12-01T06:03:15Z (DigiCert, Inc.) |
| 2026/12/02/060326Z | d74be3e02b45... | 1741 | valid | 978439 (2026-12-02T06:22:55Z) | 2026-12-02T06:03:28Z (DigiCert, Inc.) |
| 2026/12/03/060323Z | 087e1ce1495f... | 1742 | valid | 978586 (2026-12-03T06:18:45Z) | 2026-12-03T06:03:25Z (DigiCert, Inc.) |
| 2026/12/03/090320Z | 69d16b10eefc... | 1740 | valid | 978601 (2026-12-03T09:14:17Z) | 2026-12-03T09:03:22Z (DigiCert, Inc.) |
| 2026/12/03/100318Z | 087e1ce1495f... | 1742 | valid | 978608 (2026-12-03T10:49:42Z) | 2026-12-03T10:03:20Z (DigiCert, Inc.) |
| 2026/12/04/060310Z | f1d23dc32665... | 1743 | valid | 978720 (2026-12-04T06:40:11Z) | 2026-12-04T06:03:12Z (DigiCert, Inc.) |
| 2026/12/05/070314Z | f6d9f485b35d... | 1744 | valid | 978849 (2026-12-05T07:22:44Z) | 2026-12-05T07:03:16Z (DigiCert, Inc.) |
| 2026/12/06/060315Z | 0cdb28a0e699... | 1745 | valid | 978980 (2026-12-06T06:08:29Z) | 2026-12-06T06:03:17Z (DigiCert, Inc.) |
| 2026/12/07/070318Z | 5581d1d13d95... | 1746 | valid | 979129 (2026-12-07T07:26:05Z) | 2026-12-07T07:03:20Z (DigiCert, Inc.) |
| 2026/12/08/070316Z | 8c28d142f5f8... | 1747 | valid | 979250 (2026-12-08T07:08:16Z) | 2026-12-08T07:03:17Z (DigiCert, Inc.) |
| 2026/12/09/060340Z | 3159708a8e3d... | 1748 | valid | 979379 (2026-12-09T06:09:54Z) | 2026-12-09T06:03:42Z (DigiCert, Inc.) |
| 2026/12/10/060315Z | b157dcb9d7eb... | 1749 | valid | 979517 (2026-12-10T06:18:08Z) | 2026-12-10T06:03:17Z (DigiCert, Inc.) |
| 2026/12/11/060334Z | d81eb18436c4... | 1750 | valid | 979651 (2026-12-11T06:20:34Z) | 2026-12-11T06:03:35Z (DigiCert, Inc.) |
| 2026/12/12/060320Z | a7fe1fa0b09e... | 1751 | valid | 979768 (2026-12-12T06:49:59Z) | 2026-12-12T06:03:22Z (DigiCert, Inc.) |
| 2026/12/13/060312Z | 7c42d53eed81... | 1752 | valid | 979932 (2026-12-13T06:14:08Z) | 2026-12-13T06:03:14Z (DigiCert, Inc.) |
| 2026/12/14/070313Z | 654565876b8b... | 1753 | valid | 980100 (2026-12-14T07:20:54Z) | 2026-12-14T07:03:14Z (DigiCert, Inc.) |
| 2026/12/15/060322Z | 96b0bbb7e5cb... | 1754 | valid | 980241 (2026-12-15T06:10:02Z) | 2026-12-15T06:03:23Z (DigiCert, Inc.) |
| 2026/12/16/060326Z | 5811f21f658f... | 1755 | valid | 980377 (2026-12-16T06:11:04Z) | 2026-12-16T06:03:28Z (DigiCert, Inc.) |
| 2026/12/17/060324Z | f6b2d9a72902... | 1756 | valid | 980523 (2026-12-17T06:29:58Z) | 2026-12-17T06:03:28Z (DigiCert, Inc.) |
| 2026/12/18/060319Z | 42f629e414c3... | 1757 | valid | 980638 (2026-12-18T07:06:04Z) | 2026-12-18T06:03:21Z (DigiCert, Inc.) |
| 2026/12/19/060313Z | 63c954595776... | 1758 | valid | 980757 (2026-12-19T06:11:07Z) | 2026-12-19T06:03:14Z (DigiCert, Inc.) |
| 2026/12/20/060319Z | 16088e47a764... | 1759 | valid | 980889 (2026-12-20T06:06:48Z) | 2026-12-20T06:03:20Z (DigiCert, Inc.) |
| 2026/12/21/060307Z | 1ff5d50367ed... | 1760 | valid | 981033 (2026-12-21T06:17:11Z) | 2026-12-21T06:03:09Z (DigiCert, Inc.) |
| 2026/12/22/070316Z | c4be03d7165d... | 1761 | valid | 981148 (2026-12-22T08:45:20Z) | 2026-12-22T07:03:17Z (DigiCert, Inc.) |
| 2026/12/23/070316Z | 3dc73a18f2ae... | 1762 | valid | 981285 (2026-12-23T07:27:27Z) | 2026-12-23T07:03:17Z (DigiCert, Inc.) |
| 2026/12/24/060329Z | c51b968dbf03... | 1763 | valid | 981402 (2026-12-24T06:27:04Z) | 2026-12-24T06:03:31Z (DigiCert, Inc.) |
| 2026/12/24/233801Z (new) | 1c9a87a94019... | 1770 | valid | 981485 (2026-12-24T23:50:10Z) | 2026-12-24T23:38:03Z (DigiCert, Inc.) |
| 2026/12/24/234601Z (new) | 5d256903134e... | 1771 | valid | 981485 (2026-12-24T23:50:10Z) | 2026-12-24T23:46:03Z (DigiCert, Inc.) |
| 2026/12/25/000314Z (new) | 24a0e28fe125... | 1775 | valid | 981490 (2026-12-25T00:29:28Z) | 2026-12-25T00:03:15Z (DigiCert, Inc.) |
| 2026/12/25/010319Z (new) | 8ee95a28f5f7... | 1833 | valid | 981495 (2026-12-25T01:23:24Z) | 2026-12-25T01:03:20Z (DigiCert, Inc.) |
| 2026/12/25/020332Z (new) | aa6030b75cb7... | 1936 | valid | 981499 (2026-12-25T02:45:17Z) | 2026-12-25T02:03:34Z (DigiCert, Inc.) |
| 2026/12/25/030325Z | e1cac189bfcc... | 1938 | pending: no verdict yet (its RFC 3161 tokens hold) | pending at the calendars | 2026-12-25T03:03:27Z (DigiCert, Inc.) |
| 2026/12/25/040319Z | 104660b6866f... | 1939 | pending: no verdict yet (its RFC 3161 tokens hold) | pending at the calendars | 2026-12-25T04:03:20Z (DigiCert, Inc.) |
| 2026/12/25/050326Z | 99eb9b9f7292... | 1942 | pending: no verdict yet (its RFC 3161 tokens hold) | pending at the calendars | 2026-12-25T05:03:27Z (DigiCert, Inc.) |

**Agreement with the earlier verdict.** The 257 anchors valid at 00:19 UTC are valid here too, with the same earliest blocks and times.

**Reading the times.** An anchor's time proofs bound when its files existed
from above: the files existed no later than that time. A Bitcoin block's
header time is set by its miner. Consensus keeps it later than the median of
the 11 blocks before it, and no more than two hours ahead of the network's
clock.

**Index and links.** [`verdict.txt`](verdict.txt) holds the verdict on the
whole set, including `index.jsonl` and the link from each anchor to the one
before it.
* `anchor_set.index`, pass: index.jsonl lists all 265 anchors in time order, and each manifest links to the anchor before it.
* These links are the manifests' own statements. No proof covers them.
* The mirror's history adds a record the links lack. Across its 354 commits,
  no file is removed, and only two kinds of file change:
  * `index.jsonl` changes 264 times, and each version begins with the whole of the one before it.
  * `root.preimage.ots` changes once in each of 262 anchors, when the pending proof is replaced by one over the same digest holding a Bitcoin attestation.
* That history is only as good as its host. Clone it fresh later and compare
  it with the commit named above; a rewrite would show.

**Per-anchor verdicts.** Each anchor's full verdict is under
[`anchors/`](anchors), with every check, its reasons, what it relied on and
what it does not establish.

## What these verdicts do not establish

* who wrote the content, or how it was written;
* that the content is true, original, or free of AI assistance;
* that the content did not exist earlier than the anchor.

## Reproduce

```sh
git clone https://github.com/Korentsvit/fundingmachine-anchors
git -C fundingmachine-anchors checkout ce83b7910f7dd09df41c224fe341691f04ea18f4
python tools/fetch_headers.py fundingmachine-anchors/anchors headers.txt   # two explorers, compared
fm-verify anchors fundingmachine-anchors/anchors --all --headers headers.txt --roots /etc/ssl/certs/ca-certificates.crt
```

`tools/anchor_verdict.py` writes this directory from the same inputs. `--json`
gives the machine-readable verdict; it is not committed, since it repeats every leaf.
