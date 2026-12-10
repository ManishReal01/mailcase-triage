# PhishLens

**A local-only first pass for suspicious email.** Point it at an exported .eml file and it explains which signals deserve a closer look. No browser, mailbox connection, third-party dependencies or API keys.

![Two fictional messages compared using captured PhishLens output](docs/demo.png)

## Quick start

Python 3.10 or newer. Run from the repository directory:

~~~sh
python3 phishlens.py fixtures/needs-review.eml
python3 phishlens.py fixtures/plain.eml --json
python3 -m unittest -v
~~~

The review fixture flags different From/Reply-To hosts, different visible-link and destination hosts, and an attachment extension associated with active content. The ordinary fixture returns “No tested indicators found.” Both are fictional and use reserved names. See [actual output](docs/review-demo.txt) and the [triage case note](docs/triage-case.md).

## What it checks

- **Headers:** compare exact normalized From and Reply-To hosts; flag missing or ambiguous fields. Treat Authentication-Results in an exported message as unverified without a trusted receiving mail system.
- **Links:** compare URL-like anchor labels to actual HTTP(S) destinations, and flag embedded user information, literal IPs, and encoded internationalized hosts. Output shows defanged hosts only, never full URLs.
- **Attachments:** count attachments and flag extension metadata associated with active content. Do not open, decode or execute attachment content, or inspect attached messages.
- **Bounded parsing:** 2 MiB file ceiling, bounded MIME traversal, decoded text and link counts. Warnings mark partial or malformed analysis.

## Safety and limitations

Run on a local copy, preferably in your normal analyst sandbox. The tool does not open links, resolve DNS, check reputation, expand shorteners, render supplied HTML, or verify SPF/DKIM/DMARC. It does not print message bodies, subjects, address local-parts, filenames or link paths. A hostname can itself be sensitive, so review output before sharing it. Do not commit real messages or private indicators.

Different exact hosts can be legitimate. Display names, QR codes, image-only messages, scripts, and attachment payloads are out of scope. This is triage support, not a phishing verdict; an absence of tested signals does not establish safety. Exit code 2 means an unreadable or unsupported input; 0 means a report was generated, not that a message is safe.

## How this demonstrates analyst work

Inspect the reported evidence, write a narrow disposition, and state what the result cannot establish. The [case note](docs/triage-case.md) models that handoff. This is a portfolio project, not production email security infrastructure.

References: [Python email parser](https://docs.python.org/3/library/email.parser.html), [URL parsing security](https://docs.python.org/3/library/urllib.parse.html#url-parsing-security), [RFC 8601 trust boundary](https://www.rfc-editor.org/rfc/rfc8601.html#section-1.2), [RFC 2606 reserved names](https://www.rfc-editor.org/rfc/rfc2606).
