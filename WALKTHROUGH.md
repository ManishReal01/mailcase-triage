# Mailcase Triage: live analyst walkthrough

Historical release snapshot. See the [current release candidate](docs/release-rc1.md) for current behavior, screenshots and tests.

## What you are running

Mailcase Triage is an independent Python tool that triages exported email evidence. The same parser powers both the CLI and the browser workbench; the examples below are processed on demand, not canned results. The workbench runs on your own computer and binds only to IPv4 loopback. It is not a hosted email-uploads service.

You need Python 3.10+ and a modern browser. No API keys, package installs, mailbox access, or live phishing samples are needed.

    git clone https://github.com/ManishReal01/mailcase-triage.git
    cd mailcase-triage
    python3 mailcase_web.py

Open **http://127.0.0.1:8774**. Use the printed port if you pass a different one with the optional port argument. Do not expose the port to your LAN, tailnet or a tunneling service. Stop the process with Ctrl+C. If you prefer command-line only, nothing needs to listen on a port.

## Case 1: a routine synthetic file

1. Click **Routine mail**, or use **Choose a local .eml file** to choose fixtures/plain.eml and click **Analyze file**.
2. Confirm “No tested indicators found,” with one HTTP(S) link inspected and no attachments.
3. The tool reports a defanged hostname and does not visit the destination. This outcome is not a safety label: this implementation does not assess image content, reputation, or verified authentication.

## Case 2: a message that merits review

1. Click **Review signals**, or choose fixtures/needs-review.eml.
2. Confirm the suggested review flags: From and Reply-To host mismatch, mismatch between a URL-like label and the real destination, and an attachment extension associated with active content.
3. Check the evidence line, not just the headline. The target and label are different, but legitimate link tracking and support workflows may also use different hosts. The sample includes a fictional authentication pass header; the tool correctly treats it as an unverified claim.
4. Disposition for the exercise: verify independently with the claimed sender and their trusted mail system. Do not label it confirmed phishing or open the attachment.

## Case 3: archive evidence with a hash

1. Click **ZIP evidence**, or upload zip-training.eml.
2. Find the decoded attachment size and SHA-256, and the ZIP summary: two central-directory entries, one extension associated with active content, and zero encrypted entries in this fixture.
3. Nothing was extracted, run, or recursively opened. The .js-looking member contains inert training text. A filename extension is not evidence that the file is malicious, and a hash is an identifier rather than a verdict.
4. To verify the hash independently, use Python’s standard email parser to decode the attachment in memory and hash those bytes, or compare the CLI and browser outputs for the same file. The file inputs and tooling in this exercise are synthetic; do not export unfamiliar real attachments to reproduce the demo.

## Case 4: header-only analysis and analyst handoff

1. Click **Headers only** for the built-in example. To use the paste flow, paste the header block from a fictional fixture into **Or paste raw headers**, then click **Analyze headers**.
2. Confirm there are zero body links and zero attachment parts, even when the full source fixture includes an attachment. From/Reply-To and selected header presence still appear. No full headers or recipient data are copied into the output.
3. Click **Export JSON** for a local download. Inspect the saved file: schema_version (also present in CLI JSON), selected domains and counts, observed indicators, and caveats. It omits the input filename, subject, body, address local-parts and raw header fields. Domains and hashes can still be sensitive in a real investigation; review them before sharing.
4. Write a handoff: observed evidence, a reasonable benign alternative, what to verify, and your disposition. See the [example note](docs/triage-case.md) for the decision format. The app provides evidence; it does not decide incident severity or send a reply.

## Case 5: a legitimate-looking list that still triggers review

1. Click **Mailing-list lookalike**. It is a fictional list bulletin. Notice one signal: the reply host differs from the sender host.
2. Read the context. Mailing-list and ARC fields are present, and the two reported authentication services give different SPF and DMARC outcomes. These are claims, not trusted verification.
3. If relay context is needed, enable **Include defanged relay IP hints in the report** and analyze again. A documentation address appears. The tool neither attributes it to the sender nor contacts it. The option is off by default.
4. Disposition: verify the list or reply address against an independent known source. A one-signal result isn't a reason to condemn a benign-looking workflow. See [coverage and blind spots](COVERAGE.md).

## Reproduce and verify

    python3 -m unittest -v
    python3 mailcase.py fixtures/plain.eml
    python3 mailcase.py fixtures/needs-review.eml
    python3 mailcase.py zip-training.eml --json
    python3 mailcase.py fixtures/needs-review.eml --headers-only

To rebuild the ZIP training input deterministically, run `python3 make_training_zip.py` in the repository. This writes only the named training fixture. A regression test compares generated bytes with the committed fixture. See [data provenance](DATA-PROVENANCE.md), [security boundaries](WORKBENCH-SECURITY.md), and [test output](workbench-tests.txt). The [release guide](RELEASE-VERIFICATION.md) lists the tested environment and optional Tk checks.

## Browser evidence

The screenshots below are from live runs of the loopback workbench against synthetic inputs. They demonstrate what was observed in these examples, not how accurately the heuristics would classify real-world mail.

![Actual local upload of the synthetic ZIP email and the visible metadata and SHA-256](evidence-zip.png)

![Actual header-only result showing zero links and attachments](evidence-headers.png)

![Actual routine fixture result with bounded no-indicators wording](evidence-routine.png)

![Actual mailing-list lookalike showing mixed authentication claims and context](evidence-list.png)

## Optional browser verification

The automated suite covers the CLI and loopback HTTP request boundary. The separate browser harness actually selects a synthetic .eml, submits it, checks ZIP/hash evidence, downloads JSON, pastes headers and runs the built-in examples including the lookalike with relay hints on and off. It blocks and checks any request outside the exact local origin. It saves the four screenshots referenced above.

To rerun screenshots in a development-only virtual environment, install the Python Playwright package and its official Chromium headless shell, then run the harness. Playwright is **not** a runtime requirement for Mailcase.

    python3 -m venv .venv
    . .venv/bin/activate
    python3 -m pip install playwright
    python3 -m playwright install chromium --only-shell
    python3 verify_workbench_browser.py

You can instead select a compatible Chromium binary with the CHROMIUM_BIN environment variable. See [recorded browser verification](browser-verification.txt).
