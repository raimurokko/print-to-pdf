[Deutsche Fassung](verfahren.md)

# Method: saving web pages as evidence

- **Applies to:** print-to-pdf from version 0.24.0 (command line and Chrome extension)
- **As of:** 2026-12-13
- **Status:** draft. A review by a lawyer is still pending. This document describes the method and its limits. It is not legal advice and no promise that a capture will be accepted in court.

This document is for everyone who wants to **understand, assess or check** captures made with print-to-pdf: analysts, experts, lawyers, courts. How to use the tool is described in the [guide](guide.md).

## Contents

1. [Purpose and scope](#1-purpose-and-scope)
2. [Terms](#2-terms)
3. [Principles](#3-principles)
4. [How a capture is made](#4-how-a-capture-is-made)
5. [What is created](#5-what-is-created)
6. [Safeguards](#6-safeguards)
7. [What a capture shows – and what it does not](#7-what-a-capture-shows--and-what-it-does-not)
8. [Sources of error and how they show](#8-sources-of-error-and-how-they-show)
9. [Checking by third parties, step by step](#9-checking-by-third-parties-step-by-step)
10. [Testing the tool](#10-testing-the-tool)
11. [Standards and rules](#11-standards-and-rules)

---

## 1. Purpose and scope

print-to-pdf saves a web page so that later it can be shown:
- **what** the server delivered at a certain time;
- **when** that was;
- **from which server** and over which connection;
- **how** the capture was made;
- that the files **have not been changed since**.

The method applies to publicly reachable web pages. For pages behind a sign-in, a consent window or a bot check, there is the Chrome extension. It saves the view of the person in front of the screen (section 4.2).

## 2. Terms

| Term | Meaning |
|---|---|
| **Capture** | A folder (or a ZIP file) with all files of one capture. Name: date, time, page name, ending `__ptp`. |
| **Capturing** | The one-time process: load the page, print it, write the files, compute checksums, time-stamp. |
| **Manifest** | `manifest.json`: list of all files of the capture with SHA-256 checksum. |
| **Time-stamp** | `manifest.tsr`: confirmation by an independent time-stamp authority (RFC 3161) that the manifest existed at that time. |
| **Qualified time-stamp** | Time-stamp by a qualified trust service provider under eIDAS. Whether the authority was qualified, the tool checks in the EU trusted lists (`manifest.tsr.json`). |
| **Capture log** | `capture-log.json`: every step of capturing with times, plus environment and settings. |
| **Network facts** | Part `network` of the record (JSON): redirects, server IP, response headers, TLS certificate chain, DNS answer. |
| **Reference data** | Outside data the tool relies on (EU trusted-list keys, time servers, filter lists …), with state and check date in `references.json`. |

## 3. Principles

The method follows the standard **ISO/IEC 27037** (guidelines for identification, collection, acquisition and preservation of digital evidence). The standard names goals; print-to-pdf meets them like this:

| Principle | How |
|---|---|
| **Relevance:** only what belongs to the matter | Exactly the given address is saved, no other pages. |
| **Reliability:** the result is correct and undisturbed | Fresh, empty browser environment per page; no clicks, no consent, no getting around barriers; time from an official source (PTB, protected with NTS). |
| **Sufficiency:** enough to show the matter | Print view as PDF/A, optionally screen view (MHTML, screenshot), web archive (WACZ), text version, network facts. |
| **Auditable** | Capture log with every step; this document; open source code. |
| **Repeatable** | Same settings and same version give the same method. The page itself may change (section 7). |
| **Justifiable** | Every decision of the method is explained here or in the source code. |
| **Unchanged** | Checksums of all files in the manifest, time-stamp over the manifest. A captured file is never changed afterwards. |

## 4. How a capture is made

### 4.1 Command line (standard way)

Before the first page of a run:
1. **Time:** the computer clock is compared with a time server. Default is the German national metrology institute (PTB), protected with NTS (RFC 8915). Measured offset and method are in the record (`retrieval.clock`). All times in the capture are corrected by this offset.
2. **Ad filter:** ad and tracker lists from a fixed source are loaded (at most weekly). Only blocking and hiding rules are used, never scripts.
3. **Checker:** if veraPDF is available, it is prepared for the PDF/A check.

For each page (names match the entries in `capture-log.json`):

| Step | What happens |
|---|---|
| `open-browser-context` | A new, empty browser context without cookies or history (Chrome in the background, sandbox on). |
| `ad-filter` | Network requests to ad and tracker services are blocked. The main page is never blocked. |
| `load-page` | The address is loaded. If the server answers with an error (4xx, 5xx), no capture is made. |
| `wait-for-quiet-network` | Wait until no requests are running. |
| `scroll-for-lazy-content` | Slow scrolling to the end so that late-loading images appear; then wait again. |
| `hide-ad-boxes` | Remaining ad spaces are hidden by a style sheet. The page content (DOM) is not changed. |
| `print-and-read-page` | Print as PDF with Chrome's own print function: the page's print view, without backgrounds, A4, header and footer with title, address, time and page number. Text and page facts are read from a copy of the page; the page itself does not see this. |
| `record-web-archive` | All answers of loading are taken over for the web archive. |
| `network-facts` | Redirects, server IP, headers, TLS chain and a DNS query are put together; personal data is blacked out (section 6). |
| `check-tdm` | Text and data mining reservation: the page's header and meta element, plus `tdmrep.json` and `robots.txt` once per server (can be switched off, section 5). |
| `check-pdfa` | The PDF is completed as PDF/A-2 and, if available, checked with veraPDF. |
| `build-web-archive` | The web archive (WACZ) is built. |
| `write-record` | The record (JSON) is written (with the checksums of PDF, text version and extra files). |
| `build-pdfa3-copy` | A PDF/A-3 copy with the record and the text version embedded. |

Afterwards, no longer in the log:
- The **manifest** lists all files with checksum, including the capture log.
- A **time-stamp** is obtained over the manifest. Only its SHA-256 checksum is sent, never content. Every answer is checked right away: checksum, random value (nonce), signature, certificate meant for time-stamps, chain to a trusted root.
- **With your own time-stamp authority**, the tool checks whether it was listed as a "granted" qualified time-stamp service in the EU trusted list at the time of the stamp (`manifest.tsr.json`).
- The first entry of the **chain of custody** (`<capture>_custody.jsonl` next to the folder) records the capture, with the checksums of manifest and time-stamp.
- A line in `index.jsonl` makes the capture easy to find.

Before the manifest, these are also made:
- **`capture-report.md`**: a readable technical report laid out like the collection form in Annex IV of the Berkeley Protocol (collection, target, package, services, changes, steps);
- on request, the **sealed private record** (section 6).

### 4.2 Chrome extension

The extension saves the page **as it is currently loaded in the person's browser**. This makes pages after sign-in or consent possible. Differences to the command line:
- There is no fresh browser context. The page shows what this person sees. Ads depend on the browser's settings (`adBlocking.mode` = `browser`).
- The time comes from the computer clock (`clock.method` = `system`).
- Screen view and web archive contain the person's own view. They are therefore only possible after a double confirmation and are marked in the record (`privateViewCapture`). For the web archive the page is loaded again (`reloadedForArchive`). Sign-in headers and sent form data are never stored.
- The time-stamp can be switched on and is off by default. The certificate chain is checked by `print-to-pdf validate`.
- Network facts are not available there yet.

## 5. What is created

| File | Role in the capture |
|---|---|
| `…_pdfa2u.pdf` (or `2a`/`2b`) | **The evidence**: print view as PDF/A-2 with header and footer. |
| `….json` | **Record**: addresses, times, clock, files with checksums, marking (TLP), page facts, network facts. |
| `….md` | Text version of the article; **derived**, a working aid, not evidence. |
| `….mhtml`, `….png`, `….wacz` | Screen view, screenshot and web archive; additional. |
| `…_pdfa3u.pdf` | PDF/A-3 copy with the record and the text version embedded. |
| `capture-log.json` | Capture log (section 4). |
| `capture-report.md` | Technical report (Annex IV layout). |
| *next to the folder:* `…_custody.jsonl` | Chain of custody: the capture and all later events. |
| *only in a case file:* `case.json`, `AKTE.txt` (a short note on the storage) and `ocfl/` (OCFL 1.1 storage: one object for the case log with `log/<n>.jsonl`, `stamps/`, `device-signatures/`, `signatures/`; one object per capture) | Case file: identifier, log of every capture taken in or removed with a Merkle root, a time-stamp per event, device signatures and statements (guide 3.10). Older cases (before 0.25) keep `case-log.jsonl` and `case-log/<n>.tsr` next to the capture folders. |
| *only in a case file, working aids:* `selectors.json`, `case-report_….pdf` | Selectors (terms and identifiers whose hits are marked) and case report (PDF/A: cover with the check result, list of captures with checksum, time-stamp and qualification, selector hits, log, notes on the procedure). Neither is **evidence**: they are in no manifest and not in the log; every value in the report can be checked against the captures in the storage. The search writes nothing: its index is built in memory from the captures (guide 3.10). |
| *next to the folder, only on request:* `…_private.json` | Sealed private record (section 6). Not for handing over. |
| `manifest.json` | Checksums of all files above. |
| `manifest.tsr` | Time-stamp over `manifest.json`. |
| `manifest.tsr.json` | Only with your own authority: result of the qualification check. |
| `timestamp-report.md` | Readable summary of the time-stamps: hash of the hash list (SHA-256 of `manifest.json`), and for each stamp the authority, time and qualification, plus how to check with OpenSSL. Written after the stamp and so not covered by it; `validate` compares hash, times and qualification with the verified stamps and reports any difference. The extension does not write this file. |

In the record, every file has **`origin`**: `original` for the web archive with the server's raw responses, `derived` for everything made from it (PDF, MHTML, screenshot, text version), plus `method`, how it was made. **`captureEffects`** lists every change capturing made (print view, no backgrounds, header and footer, PDF/A, blocked ads, scrolling, redactions). **`captureId`** is a fixed identifier, also in manifest, log, index and chain of custody, that stays the same when the folder is renamed. For the PDF, the record also holds **`sha1`** (from 0.23): some archives and investigation platforms look documents up by SHA-1. It is a lookup key only; SHA-1 is no longer collision resistant, and integrity rests on SHA-256 and the time-stamp.

**Original or not?** `original` says for the whole capture whether the server's raw responses are kept: `kept: true` with `role: "wacz"`, and `sameLoad` tells whether PDF, MHTML and screenshot come from the **same** page load as the web archive. The command line loads the page once: `true`. The extension loads it again for the archive: `false`. Without a web archive it says `kept: false`, and `captureEffects` names `no-original-kept`: then only renderings of the page exist. If the extension removed sign-in headers and form data from the archive, it says `credentials-removed`; the archive is then not a complete raw original.

**What the page says, what others say, what you say.** `page` holds what the page or platform states about itself (author, date, language …) – "as per platform", unchecked. `assessments` is meant for assessments by third parties, such as a C2PA check or an AI detector, with tool, version, the file concerned (role), result and time; the tool does not fill it itself yet. `marking` is your own assessment (TLP, Admiralty Code). The three are never mixed.

**Section identifiers.** Every block of the text version (heading, paragraph, list, quote, table, code) has an identifier such as `s-1a2b3c4d`. It is an HTML comment (`<!-- s-1a2b3c4d -->`) on the line before the block; Markdown viewers hide it, programs and language models read it. The identifier is the start of the SHA-256 over the block text (Unicode NFC, whitespace folded). As long as a paragraph stays the same it keeps its identifier – also in a later capture of the same page where something was added before it. The same text a second time gets `-2`. In the record, `article.sections` lists identifier, kind, level and SHA-256 of every block; the first 2000 blocks are marked, the rest follow without an identifier. Summaries should cite passages by these identifiers. The list in `article.sections` is what counts: a comment that only looks like one can also be page content (for example in a code block).

**Marking for CTI systems.** `marking.machineTags` holds TLP and Admiralty Code also as exact MISP taxonomy tags (`tlp:amber`, `admiralty-scale:source-reliability="b"`, `admiralty-scale:information-credibility="2"`). MISP and OpenCTI can take them over without a mapping table.

**Identifiers in exports.** Objects that exports make for other formats (STIX 2.1, FollowTheMoney, CASE/UCO, MISP) get fixed identifiers: UUID version 5 (RFC 9562) in this tool's own namespace `6e4ede4f-b7ec-4bb6-8a4f-193fe70f159a`, over the name `<format>/<object type>/<key>`, where the key consists only of fixed identifiers (`captureId`, case identifier, SHA-256 values, sequence numbers), never of titles or addresses. The same object therefore gets the same identifier on every computer and in every version, and platforms do not create duplicates on a second import. STIX cyber observables (url, file …) keep the rules of the STIX specification. This tool's STIX extension definition has the fixed identifier `extension-definition--20ccee7d-ba57-4615-a80c-d76ed1e825b0`.

**For connecting other tools** (import into archive, investigation or CTI systems): every file is listed in `manifest.json` with its **role** (`role`). Tools pick files by role, never by file name, because the name comes from the page address. The roles are fixed for version 1 of the manifest: new ones may be added, but none is renamed or given another meaning. The list is in the schema [`manifest-v1`](../schema/manifest-v1.schema.json):

| Role | File |
|---|---|
| `evidence-pdf` | Print view as PDF/A-2 (the evidence) |
| `evidence-pdfa3` | PDF/A-3 copy with the record embedded |
| `evidence-json` | Record (schema `evidence-v2`) |
| `article-markdown` | Text version (derived) |
| `mhtml`, `screenshot` | Screen view, screenshot |
| `wacz` | Web archive (the server's original responses) |
| `capture-log` | Capture log |
| `capture-report` | Technical report |

The time-stamp (`manifest.tsr`) covers `manifest.json` and, through its checksums, every listed file. Whoever hands on single files should hand on `manifest.json` and `manifest.tsr` with them; otherwise the time is no longer proven.

**`tdm`** records whether the rights holder reserved text and data mining in a machine-readable way (TDMRep: file, header, meta element; plus `robots.txt` rules for AI crawlers), with where it was found, the sources looked at and the time. For TDMRep, the header replaces the file and the meta element replaces both; a single reservation from any source gives `reserved`. For this, the command line asks only the printed page's server, once per run (switch off with `--no-tdm-check`).

The exact fields are described by the JSON schemas in the folder [`schema/`](../schema).

## 6. Safeguards

**Unchanged files**
- **SHA-256** for every file in the manifest. The manifest is protected by the **RFC 3161 time-stamp**, so any later change of even one character shows.
- **No overwriting:** every file is created with "must not exist".

**Chain of custody**
- Every later event is added with `print-to-pdf custody`: checked, exported, handed over, received, copied, redacted copy, deleted, note. With whom and by whom only if you say so.
- Every line holds the SHA-256 of the line before and its own. A changed, inserted or reordered line shows in `validate`; nothing is added to a damaged chain.
- **Time-stamp per event** (from version 0.12): every line gets its own RFC 3161 time-stamp over its SHA-256, saved as `<capture>_custody/<number>.tsr`; same authority as for the capture. `validate` checks that each stamp fits exactly its line, that the times do not go backwards and do not lie before the capture's time-stamp. A line can then not be rewritten later with an earlier time.
- **Receipt:** when adding an event, the tool shows the checksum and time-stamp of the new event. Give both to the other side (e.g. at a hand-over). From 0.25 also as a file (`--receipt`): the line, its checksum, the checksum of the chain up to it, and the time-stamps.
- **Hand-over and `received` as a pair** (from 0.25): `handed-over` names the recipient. `received` names the number and checksum of the hand-over it answers. The check requires that this hand-over comes earlier in the same chain and is received only once. Open hand-overs are shown. Receipts from older versions without this reference are counted, not refused.
- **What came out of it** (from 0.25): for an export, a copy or a redacted copy, the line can name the checksum of the result (`resultSha256`; for a capture, that of its manifest, plus `resultCaptureId`). Optionally it names a place in words (`location`), never automatically.
- **Link with the case** (from 0.25): `case add` continues the chain in the copy with `copied`. The `added` event in the case log names number and checksum of that line (`custodyHead`). Every further custody event of a capture in a case creates a `custody` event there with the new head. So case log, Merkle root and stamps anchor the chains too. `case check` reports a chain that was cut back or rewritten afterwards.
- **Several time-stamp authorities** (from 0.25): with `--timestamp-all` every authority stamps each event (`<number>.2.tsr` …). Missing stamps can be added with `--stamp-missing`; they only show that the line existed by then.
- **Roles** (from 0.25): a case can assign and take back roles (`role-assigned`, `role-revoked`). `case check` gives notes when someone acts in a role they did not have at the time. Roles are recorded and checked, but not enforced.
- **Storage** (from 0.25): a case is kept as an OCFL 1.1 storage root (`ocfl/`, layout 0003, SHA-256). Every step is a new version; nothing stored is ever changed. Chain lines of a capture in a case are kept as `custody/<n>.json` in its object.
- **Device** (from 0.25): with a device key (`device init`, SLH-DSA-SHA2-128s, encrypted with a passphrase) every new line names the device and carries a signature next to it (`<number>.dsig`, text `print-to-pdf/device-signature`, identifier and SHA-256 of the line). Key holders register devices deliberately and revoke them (`device-added`, `device-revoked`, each signed at once with the case signing key; unencrypted cases can have their own key for this). What a revoked device signed counts only if a time-stamp puts it before the revocation. The signature proves the device, not the person at it.
- **Limit:** if the last events are deleted **together with** their stamps, the chain alone does not show it. It shows as soon as someone presents a receipt for a later event; `validate` names the time of the last stamped event for this. Events without a stamp (older versions, no network, `--no-timestamp`) are counted, not refused.

**Protection of the person capturing**
- The capture holds at most a **pseudonym** (`--collector`) and a description of the virtual identity used (`--persona`), never a real name, never your own IP address.
- If you must keep these details for a court, use the **sealed private record** (`--private-record`). It lies *next to* the folder (file permissions for you only) and holds computer and user name, output folder, local network addresses, DNS servers, time zone and, if you want, real name and own IP (`--collector-name`, `--collector-ip`).
- Only its **SHA-256** goes into the manifest. A random addition (salt) prevents guessing the content by trial. The folder can therefore be handed over without exposing the person. If the file is shown later, the time-stamped hash proves it existed like this at the time of capture. Your own public IP is never looked up automatically.

**Time**
- Retrieval time from an official time source (PTB), protected with NTS. If it is not reachable, the record says so.
- Cross-check: if retrieval time and time-stamp time differ by more than 10 minutes, the tool warns.

**Qualified time-stamp**
- Check against the signed **EU trusted lists**. The trust anchors are the keys published in the **Official Journal of the EU**; key changes are followed through the Commission's transition lists.
- What counts is the status **at the time of the stamp**.
- An out-of-date list never counts as a confirmation.

**Origin**
- Network facts from Chrome's own connection: server IP, redirects, TLS version and certificate chain with checksums.
- A DNS query as a cross-check.

**No influence on the page**
- Nothing is clicked, nothing is agreed to, and no barrier is got around (consent window, paywall, CAPTCHA, bot check).
- Recognised bot check pages are reported and marked in the record.
- The ad filter blocks requests and hides spaces; it does not change text and adds no code.

**Privacy**
- The user's own IP address does not appear in the capture; if it is in an address, it is replaced.
- In the network facts, cookie values, echoed client addresses and private server addresses are blacked out.
- The capture log holds no user or computer names and no paths.

**Isolation**
- The command line uses a fresh context per page.
- Chrome's sandbox is never switched off.
- Text is read in a sealed-off copy of the page.

**Traceable supply chain**
- Open source code with a bill of materials (SBOM) and licence list per release.
- Pinned checking tools (veraPDF image by digest).
- `references.json` with state and check date of all outside data.

## 7. What a capture shows – and what it does not

**A capture shows:**
- that the named server delivered this content **to this tool** at the stated time;
- that the files are **unchanged since the time-stamp**, if checksums and time-stamp are valid;
- with which method, version and settings this was done.

**A capture does not show:**
- **that the content is true.** It shows what was published, not whether it is correct.
- **what other people saw.** Pages can look different by country, language, device, sign-in, cookie choice or chance (A/B tests). The command line sees a page without sign-in and without cookies.
- **that the page looked the same before or after.** A capture is about exactly one point in time.
- **the screen view** in the PDF. The PDF is the **print view** the page provides for printing; screen view and screenshot are additional.
- **ads.** Blocked ads and trackers are missing on purpose. What was blocked is stated in the record (`adBlocking`).
- **content behind barriers.** If the page shows a consent window, a paywall or a bot check, the capture shows exactly that.
- **for sure the server behind a service such as a CDN.** The server IP is the other end of the connection; with content networks or proxies that is not the origin server. Through a proxy in your own network, it reads `REDACTED-PRIVATE`.
- **which address the browser got from DNS.** The DNS query is a separate query afterwards; Chrome may use another DNS service.
- **whether an automated analysis is allowed.** `tdm` records only machine-readable reservations (TDMRep, `robots.txt`). "None found" does not mean "allowed": a reservation may also be in the terms of use, and exceptions, for example for research (Art. 3 of Directive (EU) 2019/790), depend on the purpose.
- **a legal assessment.** With the default authorities (DigiCert, Sectigo) the time-stamp is not qualified. Only a qualified time-stamp has, in the EU, the legal presumption of correct time and integrity (eIDAS Art. 41(2)). In a dispute, the court decides on the value as evidence.
- **what happened to the capture afterwards**, except what is in the chain of custody. Copies and hand-overs without `print-to-pdf custody` are not recorded. Events deleted from the end together with their time-stamps do not show in the chain alone; receipts cover this.
- **whether an address carries opaque identifiers.** Bot check pages sometimes add coded values; recognised IP addresses are blacked out, other identifiers are not.

The **text version** (`.md`), page facts and identifiers are derived by machine and serve the work. A date read only from the page text is marked as less reliable (`confidence: low`).

## 8. Sources of error and how they show

| Source of error | How it shows |
|---|---|
| Wrong computer clock | Comparison with PTB (`retrieval.clock`); warning if retrieval time and time-stamp are far apart. |
| Time server not reachable | `clock.method` = `ntp` or `system`, with the reason. |
| Page not fully loaded | Waiting and scrolling in the log; on very long pages, images at the bottom may be missing. |
| Bot check, consent window, paywall | Warning while saving, note in the record (`notes`); the media list shows known cases. |
| Ad filter blocks too much | Number of blocked requests in the record; compare with `--no-adblock`. |
| PDF is not valid PDF/A | Result of the veraPDF check in the record; "not checked" if no checker was available. |
| Time-stamp authority not reachable | Warning; the capture is complete, only `manifest.tsr` is missing. |
| Trusted list not reachable or out of date | `trustedList.outcome` = `unavailable` or `list-expired`; the level falls back. |
| File changed, deleted or added later | `print-to-pdf validate`, or the check in section 9. |
| Outdated reference data in the tool | `print-to-pdf --version` shows the state; warning if a check is long overdue. |
| Error in the tool itself | Tests, checks and test report per release (section 10); open source code. |

## 9. Checking by third parties, step by step

All steps work **without print-to-pdf**, with freely available tools. Run the commands in the capture folder. (`jq` reads JSON; on Linux, `shasum -a 256` is also called `sha256sum`.)

**1. Are all files unchanged?**

```bash
jq -r '.files[] | "\(.sha256)  \(.path)"' manifest.json | shasum -a 256 -c
```

Every line must show `OK`.

**2. Did the manifest exist at the stated time?**

```bash
openssl ts -verify -data manifest.json -in manifest.tsr -CAfile /etc/ssl/cert.pem
openssl ts -reply -in manifest.tsr -text | grep -i "time stamp"
```

`Verification: OK` confirms the time-stamp; the second line shows the time. On Linux the file with root certificates is usually `/etc/ssl/certs/ca-certificates.crt`. For qualified authorities with an EU root, use the certificate from the trusted list:

```bash
jq -r .timestamp.anchorCertificate manifest.tsr.json > anchor.pem
openssl ts -verify -data manifest.json -in manifest.tsr -CAfile anchor.pem -partial_chain
```

If the capture was made with `--timestamp-all`, further time-stamps lie next to it (`manifest.2.tsr`, `manifest.3.tsr` …), each from another authority over **the same** file `manifest.json`. Each one is checked the same way (`-in manifest.2.tsr`). Several independent authorities keep the capture sound even if one authority later becomes unreliable or its certificate is revoked.

**3. Was the time-stamp authority qualified?** `manifest.tsr.json` names country, list, provider and service. This can be looked up in the European Commission's eIDAS dashboard (<https://eidas.ec.europa.eu/efda/>), or with `print-to-pdf validate`, which checks the signed lists again.

**4. Is the PDF valid PDF/A?** With veraPDF, the reference checker of the PDF Association:

```bash
docker run --rm --network none -v "$PWD":/data:ro verapdf/cli@sha256:33c75662a7e35b4984b1debb67b6be92aaa7831137d3b78f555f67662f8e2733 --flavour 2u /data/<file>_pdfa2u.pdf
```

The level (`2u`, `2a`, `2b`) is in the file name. The image is the one the tool uses (veraPDF 1.30.4, pinned by digest). The output must contain `isCompliant="true"`.

**5. Is the web archive fine?** With py-wacz (`pip install wacz`):

```bash
wacz validate -f <file>.wacz
```

It can be replayed with ReplayWeb.page (<https://replayweb.page>), also without an internet connection.

`wacz validate` checks the structure and every checksum in the archive; for a signed archive it reports "Has signature". py-wacz's `--verify-auth` option (0.6.0) knows only the domain mode with a certificate and reports an error for our signature in **anonymous mode**. That does not mean the signature is wrong. The signature is checked by `print-to-pdf validate <folder>` and by ReplayWeb.page; both compute it the same way (ECDSA P-384 with SHA-256).

If the web archive is **signed** (`--wacz-key`, standard "WACZ Signing and Verification 0.1.0", anonymous mode), ReplayWeb.page shows the signature and the public key. The signature alone does not say whose key it is: compare its checksum with the key the team has published and with `webArchive.signedWith.publicKeySha256` in the evidence JSON:

```bash
unzip -p <file>.wacz datapackage-digest.json | jq -r .signedData.publicKey | base64 -d | shasum -a 256
```

**6. Which certificate did the server have?**

```bash
jq -r '.network.tls.certificates[0].pem' <file>.json > server.pem
openssl x509 -in server.pem -noout -subject -issuer -dates -fingerprint -sha256
```

With the SHA-256 fingerprint the certificate can be looked up in public Certificate Transparency logs, for example at <https://crt.sh>.

**7. How was it captured?** `capture-log.json` shows every step with time and result, the tool version, browser, operating system and settings. With the same version and settings the method can be repeated. The result may differ if the page has changed.

**8. Is the chain of custody intact?** Easiest with `print-to-pdf validate`. By hand: every line of `…_custody.jsonl` is JSON; `sha256` is the SHA-256 of the line without that field (same field order, no spaces), `prev` the SHA-256 of the previous line exactly as written. The first line names the SHA-256 of `manifest.json`:

```bash
shasum -a 256 manifest.json
head -1 ../<capture>_custody.jsonl | jq -r .manifestSha256
```

Own hash of a line (here line 2) and link to the previous one:

```bash
sed -n 2p ../<capture>_custody.jsonl | jq -cj 'del(.sha256)' | shasum -a 256
sed -n 2p ../<capture>_custody.jsonl | jq -r .sha256
sed -n 1p ../<capture>_custody.jsonl | tr -d '\n' | shasum -a 256
sed -n 2p ../<capture>_custody.jsonl | jq -r .prev
```

Time-stamp of an event (here event 2), over the line without its line break:

```bash
sed -n 2p ../<capture>_custody.jsonl | tr -d '\n' > line2
openssl ts -verify -data line2 -in ../<capture>_custody/2.tsr -CAfile /etc/ssl/cert.pem
```

**9. Does a private record that is shown belong to the capture?**

```bash
shasum -a 256 ../<capture>_private.json
jq -r .privateRecord.sha256 manifest.json
```

Both values must be equal.

## 10. Testing the tool

Every version is checked before it is published:
- automatic tests (several hundred) for all parts, including forgery and random tests of the signature check;
- type checking;
- bill of materials (SBOM) and licence list;
- check of the reference data (`npm run refs:check`, at most 7 days before the release);
- check of the legal framework profiles (`npm run legal:check`): age of the last check, how far it went, and whether the official sources still answer;
- a public **media list** with more than 100 sources from all continents and their check result ([`media.md`](media.md)).

Every release comes with a **test report** (`test-report.md`), with checksum in `SHA256SUMS.txt`.

**Continuous checks (from version 0.13):** with every change, all tests, type checking, the build and the bill-of-materials check run automatically on Linux, macOS and Windows (GitHub Actions), plus an end-to-end test with a real browser. Every month the reference data is checked live and the signature check is tested with 20,000 randomly changed lists.

**Origin of release files:** from version 0.13, release files are built in GitHub Actions and carry a signed provenance statement (*build provenance*, Sigstore). To check:

```bash
gh attestation verify evidence-pdf-chrome-extension-vX.Y.Z.zip --repo raimurokko/print-to-pdf \
  --signer-workflow raimurokko/print-to-pdf/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z
```

The two last options say which workflow of this project must have made the file, and from which version tag. Without them, a statement from any other workflow of the project would be enough.

**Reproducible:** the extension ZIP can be rebuilt from the source byte for byte (fixed order, fixed time from the commit, no compression):

```bash
git checkout vX.Y.Z && npm ci && npm run build
SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" npm run pack -- rebuild.zip
shasum -a 256 rebuild.zip
```

The checksum must match the one in `SHA256SUMS.txt`.

## 11. Standards and rules

| Standard, rule | Relation |
|---|---|
| ISO/IEC 27037 | Guidelines for digital evidence; principles in section 3. No certification. |
| ISO 19005 (PDF/A) | Archive format of the evidence (PDF/A-2, copy PDF/A-3). |
| ISO 28500 (WARC), WACZ | Format of the web archive. |
| RFC 3161, RFC 5816 | Time-stamp over the manifest. |
| RFC 8915 (NTS) | Protected time query. |
| eIDAS (Regulation (EU) No 910/2014), Art. 41 | Legal effect of qualified electronic time-stamps. |
| ETSI EN 319 422, ETSI TS 119 612 | "Qualified" statement in the time-stamp; structure of the trusted lists. |
| TLP 2.0 (FIRST) | Marking for sharing. |
| Berkeley Protocol on Digital Open Source Investigations (OHCHR, UC Berkeley 2022) | Guide for digital open source investigations; mapping below. |

print-to-pdf makes **no** claim of certification under these standards. It uses them as a yardstick.

### Relation to the Berkeley Protocol

The **Berkeley Protocol on Digital Open Source Investigations** (Office of the UN High Commissioner for Human Rights and Human Rights Center, UC Berkeley, 2022) describes how digital, publicly available information is collected for investigations into human rights violations, international crimes and similar cases. It divides an investigation into phases. print-to-pdf covers part of them:

| Phase in the Berkeley Protocol | Contribution of print-to-pdf |
|---|---|
| Online inquiry | none; finding the sources is up to you. |
| Preliminary assessment | Topics and tags (`--topic`, `--tag`) and the marking (TLP, Admiralty Code) record the first assessment. |
| **Collection** | The core of the tool: save the page with address, time, server, connection and method; capture log and technical report in the Annex IV layout; pseudonym and virtual identity; real name and own IP only sealed. |
| **Preservation** | Checksums, manifest, time-stamp (qualified if wanted), PDF/A, web archive; capture folders that are never changed. |
| Verification | Aids, no decision: network facts (server, certificate, DNS), page facts (date, authors, publisher), screen view. Checking whether the content is genuine remains your task. |
| Investigative analysis | Text version and machine-readable data for your own analysis; no analysis by the tool. |

The protocol also asks for complete documentation of how evidence is handled (chain of custody). For the capture, the capture log, manifest and time-stamp provide this. For later actions there is the chain of custody `…_custody.jsonl` (section 6, with its limit).

On the **digital security of investigators**: the command line loads pages without sign-in and without cookies. It does not, however, hide your own IP address from the target site; that needs separate network paths.

