# Triage coverage and blind spots

Mailcase helps an analyst decide what to verify next. More checks do not make it an email gateway or prove an email is malicious. The evidence here is reproducible, with fictional messages and inert attachment bytes.

## Side-by-side feature review

Comparison source: the [independent PhishLens project README](https://github.com/phishlens/phishlens.github.io#readme). This compares documented features, not detection rates.

| Analyst question | Mailcase coverage | Difference or remaining limit |
| --- | --- | --- |
| What did the sender claim, and what did a gateway report? | From and Reply-To hosts, selected header counts, duplicate-field warnings, and a limited summary of reported SPF, DKIM and DMARC outcomes per authentication service. | Not a full raw-header viewer or authentication verifier. It does not pick a trusted hop automatically. |
| Could legitimate routing explain the warning? | Notes mailing-list, ARC and automation headers and mixed authentication claims. A documented lookalike shows why a real discrepancy is not a verdict. | Context never suppresses findings or proves legitimacy. Read the original message in the trusted mail system. |
| What endpoints should an analyst inspect? | Defanged link hosts and visible-label mismatches; optional Received IP hints in the browser and CLI; CLI brand mapping and manual VirusTotal pointers for eligible relay IPs and hashes. | PhishLens documents more manual IP lookup providers. No automatic lookups, redirect following, or QR/image analysis. Relay IPs can be copied or misleading and are not attributed to the sender. |
| What can we tell about the attachment without opening it? | MIME label, size, SHA-256, double-extension and active-type warnings, narrow PDF/ZIP/PNG/JPEG/GIF prefix checks, ZIP directory counts, encryption flag and nested archive clues. | A prefix is not validation or a malware verdict. Non-ZIP contents, embedded messages and nested archives are not opened. |
| What can we hand off? | Redacted JSON evidence that can be re-run locally from the original message. | No raw attachment export, including password-protected repackaging. This is intentional: the tool helps triage evidence without distributing executable samples. |

## What the exercises demonstrate

| Case | Observed result | Reasonable analyst next step |
| --- | --- | --- |
| `fixtures/plain.eml` | No tested indicators; one ordinary link inspected. | Don't treat a quiet result as an allow decision. |
| `list-forward.eml` | One signal: From and Reply-To differ. The fixture is a fictional mailing list with ARC headers and mixed SPF and DMARC claims. | Verify the list and reply destination independently; don't call it phishing from the mismatch alone. |
| `fixtures/needs-review.eml` | Reply host and shown link host differ from their counterparts; attachment extension merits review. | Verify the sender through a known channel and keep the attachment unopened. |
| `zip-training.eml` | One hashed attachment, two directory entries, one active extension. | Record the hash as an identifier, not a verdict. ZIP contents were not read. |
| Header paste | Header observations only. Link and attachment checks did not run. | Request the original exported message if body and payload evidence matters. |

The test fixtures also check malformed or excessive auth headers, quoted values and comments, duplicate identity fields, and recognized file-prefix mismatches using inert bytes. No private mail, actual threat-intelligence lookup, or detection accuracy measurement was used.

## How to read the authentication summary

Each row reflects what a field **claims**, not what Mailcase independently validated. Only capped SPF, DKIM and DMARC result tokens are summarized. Comments, quoted values and result properties (which may contain mailbox identities) are not exported. Unsupported or skipped fields can make a report incomplete. Different evaluations may legitimately refer to different hops or signing identities. For decisions that depend on authentication, check the original serving gateway's evidence and see [RFC 8601 §1.2](https://www.rfc-editor.org/rfc/rfc8601.html#section-1.2).

[Run the exercises and view the live screenshots](WALKTHROUGH.md) · [Data provenance](DATA-PROVENANCE.md)
