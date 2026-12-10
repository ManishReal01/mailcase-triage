# Mailcase Triage

**A local email-evidence workbench.** Review exported .eml files or raw headers and get an explainable triage note. It does not connect to a mailbox, open links, render message HTML, or upload messages or attachments.

## Quickstart

With Python 3.10+:

~~~sh
git clone https://github.com/ManishReal01/mailcase-triage.git
cd mailcase-triage
python3 mailcase_web.py
~~~

Open **http://127.0.0.1:8774**. Choose a local file, paste raw headers, or run one of the fictional examples. Export a redacted JSON evidence report without uploading the email to an external service.

![Live ZIP evidence from the loopback workbench](evidence-zip.png)

- [Live walkthrough and four browser screenshots](WALKTHROUGH.md)
- [Feature comparison, false positives and blind spots](COVERAGE.md)
- [Where the fixture data comes from](DATA-PROVENANCE.md)
- [Workbench safeguards and limitations](WORKBENCH-SECURITY.md)
- [Final release guide and verification matrix](RELEASE-VERIFICATION.md)
- [38 automated tests](workbench-tests.txt) and [browser verification output](browser-verification.txt)

The screenshots are actual browser output from synthetic inputs. This is a portfolio workbench, not a hosted upload app or a claim of phishing detection accuracy.

## CLI and desktop interface

Python 3.10 or newer. No third-party Python packages are required for the CLI.

~~~sh
python3 mailcase.py fixtures/needs-review.eml
python3 mailcase.py fixtures/plain.eml --json
python3 mailcase.py fixtures/needs-review.eml --headers-only
python3 mailcase.py fixtures/needs-review.eml --brand "Training team=example.test"
python3 -m unittest -v
~~~

Optional local desktop interface with Tk installed: `python3 mailcase_gui.py`. Choose a file or paste headers. Enter optional brand criteria as `Brand name=example.test`. The GUI does not require a server and does not open links.

## Evidence features

- **Headers:** Exact normalized From/Reply-To hosts, counts of selected header fields, and optional unverified relay IPs from Received. Claims for SPF, DKIM and DMARC are grouped by their reported authentication service; none are verified. Mailing-list and ARC context can explain otherwise concerning clues. Header-only mode does not inspect body content or attachments.
- **Links:** Compare URL-like labels with their actual HTTP(S) hosts. Report only defanged hosts, never bodies, subjects, URL paths, queries, or address local-parts.
- **Attachments:** Report MIME type, extension, decoded byte count and SHA-256 for eligible parts within the capped input. Flag potentially misleading double extensions and active-content extensions, without printing filenames. Compare a small set of recognized file prefixes with claimed extensions; this is not file validation. Never execute, save, export, or open attachments in external applications.
- **ZIP metadata only:** Count encrypted, nested and potentially active members using the central directory. Never read member contents, recurse into nested archives, decrypt, or extract.
- **Optional brand hints:** Supply a display-name phrase and expected domain; mismatches are context, not a verdict.
- **Optional manual lookups:** `--lookup-links` prints fixed-provider VirusTotal URLs from eligible SHA-256 hashes and public Received IPs. It never opens a URL or sends a request. Following a lookup shares the indicator with that provider; review rules before you do it. Documentation and private IPs are not linked.

## Limits and privacy

Inputs are capped at 2 MiB, MIME parsing and output are bounded, and the ZIP listing inspects up to 100 entries per analyzed attachment. An attached email is not recursively inspected. Hashes and hosts can be sensitive; keep real artifacts and reports out of public repositories. Treat any attachment and any claimed relay or authentication result as untrusted.

Different exact hostnames can be legitimate. Quoted or unusual MIME, unusual encodings, images, QR codes, archives other than ZIP, external reputation, and provider-verified SPF/DKIM/DMARC are not established by this analysis. “No tested indicators found” is not a safe label. Exit code 0 means a report was produced; 2 means the input was unreadable or unsupported.

The public fixtures are fictional. The README image is a real browser capture. See the [analyst handoff](docs/triage-case.md) for an example decision and the [current test output](workbench-tests.txt) for reproducibility.

Feature inspiration: [the separately maintained PhishLens project](https://github.com/phishlens/phishlens.github.io). This Python implementation, documentation, fixtures and visual demo are independent; no code or assets were copied. The GitHub repository was renamed from the earlier working title to avoid confusion.

References: [RFC 8601](https://www.rfc-editor.org/rfc/rfc8601.html#section-1.2), [Python email parser](https://docs.python.org/3/library/email.parser.html), [Python ZIP documentation](https://docs.python.org/3/library/zipfile.html), [RFC 2606](https://www.rfc-editor.org/rfc/rfc2606).
