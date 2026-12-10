# Workbench security boundaries

**Deployment model:** Single-analyst local development tool. IPv4 127.0.0.1 only; no public bind option, persistent records, server request log, API keys, plug-ins, or remote calls. Do not put it behind a proxy or tunnel.

- **Request boundary:** An exact loopback Host is required, and writes require exact same-origin Origin plus a per-run random token. No CORS is enabled. Fixed routes are used; an uploaded name never becomes a server path.
- **Input boundary:** Raw bytes, one valid Content-Length, a 2 MiB ceiling, no Transfer-Encoding, and a read timeout. MIME depth, part counts, decoded text and links are capped by the analyzer. No recursive archive processing.
- **Presentation:** HTML is authored by this repository, not supplied by an email. Browser findings use textContent and are not clickable. A restrictive CSP denies framing, external scripts, network destinations other than the loopback origin, and browser form submission. A message can contain personally identifying domains or hashes even when raw values are omitted; review before exporting.
- **Attachment behavior:** Count/hash supported decoded attachment bytes in memory; ZIP uses the central directory only. No member decompression or decryption, sample download, external submission, or automatic URLs.
- **Evidence and caveats:** Host mismatch is a heuristic. Unverified mail authentication claims remain unverified. Optional relay hints also appear in JSON exports when enabled; review that report before sharing. File prefixes are metadata-level signals, not format validation. Absence of evidence is not evidence of safety. The tests do not substitute for a production security audit, parser fuzzing, malware handling procedures or reputation data.

Report a suspected vulnerability privately instead of posting real emails, PII or live malicious artifacts in Issues. For ordinary bugs, use a minimal fictional fixture with reserved domains.
