# Mailcase Triage

Mailcase turns one exported email or header block into a local evidence report. It identifies specific reasons for human review and shows what the scan covered. The workbench, CLI and optional Tk interface share a Python analysis engine.

## Try it in two minutes

Unzip the release. In the folder containing `mailcase_web.py`, run this with Python 3.10 or newer. The workbench uses the standard library.

```sh
python3 mailcase_web.py
```

Open **http://127.0.0.1:8774**. Stop the server with Ctrl+C. If the port is occupied, start it with `python3 mailcase_web.py --port 0` and open the printed address.

1. Choose **Deep review**. Find the link whose label names `notices[.]example[.]test` but whose target is `evidence[.]example[.]test`. A separate observation records a password input. Read the next step and the note about the unresolved relative link.
2. Choose **Mailing-list lookalike**. The reply address differs here too, but the list headers provide a plausible explanation. A signal prompts a question about intent.
3. Choose **Partial scan**. The unsupported body produces zero signals and an incomplete outcome. Compare **Routine mail**, where the tested rules found no indicator in the inspected content. Neither outcome establishes safety.
4. Open **Full text report** for the complete record, including relay times and attachment metadata when available. **Export JSON** saves the current v1 report. **Clear case** removes the current inputs and results from the page.

![Deep review in the local workbench](evidence-deep-review.png)

## What travels and what stays local

The workbench binds to IPv4 loopback and analyzes up to 2 MiB in memory. It never fetches email links, renders message HTML, executes attachments, extracts ZIP members, or queries a reputation service. The app has no mailbox integration, AI runtime, or case database. Export is explicit. A report can still contain defanged domains, hashes, times and, if selected, relay IP hints. Treat exports as sensitive.

CLI users can opt into printing manual provider links with `--lookup-links`. Opening one separately would disclose its indicator to the provider.

## Terminal and desktop

```sh
python3 mailcase.py fixtures/deep-review.eml
python3 mailcase.py fixtures/deep-review.eml --json
python3 mailcase.py list-forward.eml --headers-only
python3 mailcase.py --help
python3 -m unittest discover -v
```

Header-only analysis skips body and attachments. Exit status 0 means a report was produced. Exit status 2 means the input could not be read or parsed. The optional local desktop entry point is `python3 mailcase_gui.py` and requires Tk.

## Evidence and scope

- [Release changes, verification commands and mobile screenshot](docs/release-rc1.md)
- [Design comparison and labeled synthetic matrix](docs/scanner-comparison.md)
- [Analysis pipeline and interview guide](docs/how-mailcase-works.md)
- [Scope and blind spots](COVERAGE.md), [fixture provenance](DATA-PROVENANCE.md), and [local-server safeguards](WORKBENCH-SECURITY.md)
- [Current Python test output](docs/current-tests.txt) and [current browser run](docs/current-browser.txt)

The seven labeled matrix cases exercise expected dispositions and exact signal categories. These and the other synthetic tests provide regression evidence. Real-world accuracy, identity verification and operational effectiveness have not been measured.
