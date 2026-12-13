# How Mailcase works

Mailcase Triage is an offline, rule-based workbench for the first look at a suspicious email. Its output is a set of explainable observations and a review recommendation, not a phishing verdict, antivirus scan, or reputation check.

## Run it

From the repository root with Python 3.10 or newer:

```sh
python3 mailcase_web.py
# Open http://127.0.0.1:8774, then select Deep review.
python3 mailcase.py fixtures/deep-review.eml
python3 mailcase.py fixtures/deep-review.eml --json
python3 mailcase.py fixtures/deep-review.eml --headers-only
python3 -m unittest -v
```

The desktop interface (`mailcase_gui.py`, if Tk is installed), CLI and browser workbench all use the same analyzer. The browser talks only to a Python server on the same computer. It does not send the email to a public website.

## From email to report

1. **Ingest.** The CLI reads a capped file; the browser sends the selected bytes or pasted header text to loopback. The browser workbench checks the exact local host, origin and a session token. There is no mailbox connection or persistence.
2. **Parse.** Python’s `email` library parses the MIME structure. The analyzer separates top-level headers, plain text, HTML and attachment parts, under input, text, depth and item limits. Header-only mode deliberately skips the body and attachments. Embedded messages and recognized encrypted envelopes are excluded and called out.
3. **Compare headers.** The analyzer normalizes hostnames and compares From and Reply-To. Sender and Return-Path may appear as separately reported hosts, not verified identities. Mailing-list and ARC metadata provide context. SPF, DKIM and DMARC values from the message are claims attributed to their reported authentication service; Mailcase does not select a trusted gateway, resolve DNS or cryptographically verify them. [RFC 8601 §1.2](https://www.rfc-editor.org/rfc/rfc8601.html#section-1.2) explains why that trust boundary matters.
4. **Inspect text and markup without rendering.** A bounded text scan recognizes HTTP(S) candidates. A Python HTML parser reads anchor targets, visible link-label text as supplied in the markup, and whether the markup contains a password input inside a form. It does not reproduce what a browser or mail client would display. It compares normalized hosts and extracts the authority of a scheme-relative link; it does not guess the protocol actually used, follow redirects, or resolve links without a verified base. Ordinary fragment links on the same document do not count as unresolved destinations.
5. **Inspect attachment evidence without opening files.** For eligible MIME parts, it computes SHA-256 over decoded bytes, records metadata, and compares known prefixes with the claimed extension or a narrow set of specific MIME labels. The generic `application/octet-stream` label does not assert a file type. ZIP work is limited to central-directory metadata; no member is read, extracted, decrypted or executed. A matching prefix or hash is not proof of safety.
6. **Produce evidence.** Named rules explain findings. Warnings say what failed, was skipped or could not be interpreted. Coverage counters say how much was actually inspected. The CLI and browser JSON use the same schema, with additive fields for coverage and header context. The browser shows reports as text, not as HTML. Default reports omit bodies, subjects, form values, raw URLs, address local-parts, and filenames. Exported hosts and hashes can still be sensitive; do not publish evidence from real mail.

## Walk through one fictional email

The **Deep review** demo opens [the synthetic fixture](../fixtures/deep-review.eml). An anchor says it leads to one host, but the target’s authority names another. The report shows both defanged hosts, one unresolved relative reference and a password-form cue. Sender and bounce hosts are separate pieces of routing context. Neither is treated as proof of impersonation. The outcome is **Review suggested**. A real analyst would preserve the original in the approved system and verify the contact or destination through an independent trusted source, not by using the link.

On this same fixture, the previous release returned **No tested indicators found** (zero HTTP links inspected); the new release inspects the target host, explains the two findings and records the unresolved relative reference. This is a fixed coverage gap on a controlled example, not a measured real-world accuracy gain.

Compare it with **Routine mail** and **Mailing-list lookalike**. Routine mail shows a quiet result without claiming safety. The list example keeps the discrepancy and the legitimate forwarding explanation visible together. **Review incomplete** means warnings prevented a cleanly scoped result without a triggered rule; if a finding exists, **Review suggested** can still include coverage warnings.

## Explain the engineering decisions in an interview

**What did you build?** “Mailcase is a Python tool that turns a local .eml into a redacted triage report. I can show the exact rule behind each finding and where the scan stopped.”

**Why no score or ‘safe’ label?** “Different senders and reply addresses are common in legitimate mail. A score would imply calibration I don’t have. I keep observations, context and missing evidence separate so a reviewer can make the call.”

**How did you improve it?** “I reviewed the existing pipeline, kept its local-only boundary, and added tests for the gaps I found: scheme-relative destinations, password-form markup, declared file-type mismatches, and unsupported or encrypted content. I checked benign lookalikes so ordinary bounce addresses, local anchors and inactive templates didn’t become false alerts.”

**How did you verify it?** “I ran automated tests on fictional messages, including false-positive and redaction checks, and compared the CLI output with the local workbench’s JSON response. The tests establish behavior for specified fixtures, not a real-world precision or recall rate.”

**What would you do next?** “Get a permissioned, representative and labeled evaluation set, measure each rule against both legitimate and suspicious examples, and review errors before changing the decision logic. I’d keep actual malware execution, external lookups, and authentication verification out of the current workbench.”

Use the description above after you’ve run the demo and can explain the code yourself. It’s fine to say you used AI assistance for implementation or testing. Don’t claim personal authorship of every line or production use.
