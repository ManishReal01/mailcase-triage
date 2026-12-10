# Example triage handoff

**Scope:** Fictional message, inspected offline. Not a real incident.

**Disposition:** Escalate for manual verification in the exercise. Confidence is moderate that the message merits review; there is insufficient evidence to label it phishing.

**Evidence:** Replies go to a different host from the sender. An anchor shows one URL-like host but targets another. Attachment metadata lists an active-content extension. The exported Authentication-Results line claims a pass, but neither its origin nor the authentication check has been verified.

**Benign alternative:** A legitimate service may outsource replies and use tracking links. These signals support a closer look, but do not establish impersonation or a malicious payload.

**What to verify:** Check the claimed sender independently through a known channel, and ask the receiving mail system for its trusted authentication results. Escalate attachment review only through an approved workflow; do not open it as part of first-pass triage. Document the evidence and disposition without republishing sensitive message content.

**Contrast:** The ordinary fixture has none of the implemented signals. This is a bounded observation, not a safe label.
