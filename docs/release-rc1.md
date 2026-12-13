# Release candidate 1

This candidate builds on Evidence Upgrade r2. The browser now opens with synthetic cases. It shows scan scope, observed evidence, next steps and header context, with the full CLI-style report available on demand. The new Partial scan case shows why an unsupported body can yield zero signals. Changing inputs or relay options clears stale results. Clear case restores keyboard focus to the first demo. An oversized attachment MIME label falls back to a generic type, and an unavailable size is labeled explicitly.

## Reproduce the checks

Run these commands in the extracted source folder:

```sh
python3 -m unittest discover -v
python3 -m unittest -v test_review_matrix.EvaluationMatrix
python3 mailcase.py fixtures/partial.eml --json
```

The first command includes all 63 r2 tests and two new regressions. One checks attachment metadata bounds. The other compares the partial demo's HTTP result with the CLI's entire JSON report.

The development-only browser harness requires Python Playwright and an installed Chromium. Set CHROMIUM_BIN to your local executable, or omit it when Playwright has its matching browser installed.

```sh
CHROMIUM_BIN=/path/to/chromium python3 verify_workbench_browser.py
```

The harness exercises a synthetic file upload, pasted headers, demo buttons, keyboard activation, reset focus, JSON downloads and stale-result handling. It rejects off-origin page requests and captures desktop and mobile layouts. See the [recorded browser run](current-browser.txt) and [Python results](current-tests.txt). Screenshots depict invented cases only.

![Partial scan at 320 CSS pixels](../evidence-mobile.png)

## Explain it in an interview

Show the mismatched label and target in Deep review. Point out that the rule checks strings in markup without visiting either host. Then show the mailing list, explain why its reply address could differ legitimately, and name the next piece of evidence you would seek. Finish with Partial scan and show the unsupported-part count in JSON. This makes the distinction between observation, uncertainty and analyst judgment visible.

Verification used Linux and headless Chrome. Physical phones, screen readers, Tk on a physical display and a labeled real-mail corpus were outside this release run. Earlier walkthrough screenshots and logs are retained as historical evidence.
