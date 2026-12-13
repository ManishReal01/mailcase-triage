# Design comparisons and synthetic evaluation

| Reference | Design carried into Mailcase |
| --- | --- |
| [PhishLens](https://github.com/phishlens/phishlens.github.io) | Group static header, link and attachment evidence by the finding that triggered it. Each finding shows the first three matching observations and total count. |
| [ThePhish](https://github.com/emalderson/ThePhish) | Pair observable facts with an analyst decision step. The local report has no case-system integration. |
| [SpamAssassin rule scoring](https://cwiki.apache.org/confluence/spaces/SPAMASSASSIN/pages/119543481/HowScoresAreAssigned) | Check expected outcomes on both benign and suspicious examples. These hand-authored cases cannot calibrate a score or estimate accuracy. |
| [Google Messageheader](https://toolbox.googleapps.com/apps/messageheader/) | Present normalized times and differences across adjacent relay fields. Mailcase computes these locally. |

SMTP relays prepend Received fields ([RFC 5321 §4.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.4)). Trace fields are informational ([RFC 5322 §3.6.7](https://www.rfc-editor.org/rfc/rfc5322#section-3.6.7)). Mailcase shows up to the newest 20 fields, bottom-up, without sorting by time. Each row is unverified. Only numeric timezone offsets on supported date forms are parsed. One trailing comment of up to 64 ASCII letters, digits, spaces or simple punctuation is accepted and discarded. Nested or escaped comments are unsupported. Unknown zones, unsupported comments, oversize fields and missing dates yield unavailable times. A gap breaks the delta chain. Negative deltas may reflect skew or inaccurate headers. Neither timing nor missing dates changes disposition. Relay identities are omitted from the timeline.

Run the seven labeled cases with `python -m unittest -v test_review_matrix.EvaluationMatrix`.

| Intended example | Expected disposition | Exact signals |
| --- | --- | --- |
| Routine notice | No tested indicators found | None |
| Benign mailing list with rewritten reply address | Review suggested | reply_host_differs |
| Routine service with separate bounce host | No tested indicators found | None |
| Training form with mismatched target | Review suggested | html_password_form, visible_link_host_differs |
| Training archive | Review suggested | reply_host_differs, zip_active_type_members |
| Missing sender | Review incomplete | None |
| Unsupported body | Review incomplete | None |

All seven expectations matched locally. The benign list deliberately triggers review. These examples describe behavior on synthetic inputs only. They establish neither sender identity nor real-world detection performance.

## Final workbench decisions

| Primary source | Decision in this release |
| --- | --- |
| [Microsoft Defender email entity page](https://learn.microsoft.com/en-us/defender-office-365/mdo-email-entity-page) | Its summary panel leads to a detailed message record. Mailcase starts with scope, observations, and next steps and puts the full text report in a disclosure. The local record lacks organization telemetry. |
| [VirusTotal private scanning](https://docs.virustotal.com/docs/private-scanning) | Even private analysis processes submitted material on provider infrastructure. The workbench produces a local report without enrichment requests. |
| [RFC 8601 §1.2](https://www.rfc-editor.org/rfc/rfc8601.html#section-1.2) | A trust boundary determines whose authentication assertions are meaningful. An exported file alone cannot establish that boundary, so reported claims stay labeled as unverified. |
| [W3C status messages](https://www.w3.org/WAI/WCAG22/Understanding/status-messages.html) and [reflow](https://www.w3.org/WAI/WCAG22/Understanding/reflow.html) | Announce the outcome and invalid-input feedback through a status region. Keep controls reachable by keyboard and test a populated report at 320 CSS pixels. These targeted checks do not establish accessibility conformance. |
