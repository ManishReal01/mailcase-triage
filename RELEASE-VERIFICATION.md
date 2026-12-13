# Final release and verification guide

Historical release snapshot. See the [current release candidate](docs/release-rc1.md) for current behavior, screenshots and tests.

Mailcase Triage is a small, single-user portfolio tool for **offline email evidence review**. It helps answer “what did we observe, what didn't we inspect, and what do we verify next?” It does not decide whether a message is safe or malicious.

## Try it in a fresh checkout

```sh
git clone https://github.com/ManishReal01/mailcase-triage.git
cd mailcase-triage
python3 --version                 # 3.10 or newer
python3 mailcase_web.py
```

Open **http://127.0.0.1:8774** and select **Mailing-list lookalike**, then **ZIP evidence**. Try **Export JSON** after either result. Stop the server with Ctrl+C. If the port is already in use, run `python3 mailcase_web.py --port 8775` and open the address it prints. Do not expose it to other machines.

| Entry point | Use it for | Requirements |
| --- | --- | --- |
| `python3 mailcase_web.py` | EML file picker, header paste, five demos, opt-in relay hints and versioned JSON | Python standard library and a browser |
| `python3 mailcase.py fixtures/needs-review.eml` | Repeatable scripts or terminal use, optional brand rule and manual lookup links | Python standard library |
| `python3 mailcase_gui.py` | Local desktop file picker or header paste without running a server | Tk and a graphical display; run `python3 -m tkinter` to check your install |

## How the project fits together

- **Shared core:** `mailcase.py` parses a bounded message, evaluates evidence and formats the report. `mailcase_headers.py` summarizes a small, deliberately limited subset of authentication claims.
- **Interfaces:** The CLI and browser use the same parser and versioned JSON structure. The optional Tk interface displays the same evidence as text. For equivalent inputs and options, the CLI JSON and browser report should match.
- **Privacy:** The workbench serves assets locally and does not contact URLs, reputation services or a mailbox. JSON omits raw headers, subjects, bodies, file names, mailbox local-parts and URL paths. Domains, hashes and optional defanged relay IPs can still be sensitive. CLI `--lookup-links` is optional; following or sharing a lookup can disclose an indicator.
- **Limits:** Inputs are capped at 2 MiB. No attachment extraction or execution, no nested archive traversal, no malware verdict, no provider authentication verification, no reputation lookup and no QR or image analysis. In headers-only mode, zero links and attachments means those checks did not run.

## Reproduce the release checks

```sh
python3 -m unittest -v
python3 mailcase.py list-forward.eml --headers-only
python3 mailcase.py zip-training.eml --json
```

| Check | Evidence |
| --- | --- |
| Automated suite | [Recorded results](workbench-tests.txt): parser limits, privacy and data bounds, HTTP boundaries, fixture reproducibility, consistent JSON, local documentation links and PNG checks. |
| Real Chromium run | [Recorded browser run](browser-verification.txt) and [walkthrough](WALKTHROUGH.md): file upload, ZIP hashes and metadata, raw header paste, JSON download, normal and flagged examples, and optional relay metadata. |
| Optional desktop | `python3 verify_desktop.py` with a graphical display. The smoke test creates real Tk widgets and invokes their file, paste and clear actions; the native file chooser dialog is stubbed, not automated. |
| Data and standards | [Data provenance](DATA-PROVENANCE.md), [coverage and blind spots](COVERAGE.md), [security boundaries](WORKBENCH-SECURITY.md), [license](LICENSE). |

The release checks were run on Linux with Python 3.12; Chromium is the verified browser. The Tk entry point was compiled and imported; the real-window smoke check could not run in the release environment because a display socket was unavailable. This does not certify Windows, macOS or other runtime versions, measure real-world detection accuracy, or replace an independent security review. Test only with the provided fictional fixtures when reproducing or sharing evidence.

The current public walkthrough and logs are at the repository root. Older artifacts in `docs/` (other than the [analyst handoff](docs/triage-case.md)) and `mailcase-tests.txt` are development snapshots, not the current quickstart or test count. The CLI illustration is generated from terminal output, not a browser screenshot.
