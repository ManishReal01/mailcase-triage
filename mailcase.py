"""Local, offline indicators for a single .eml message."""
import argparse
from dataclasses import asdict, dataclass, field
from datetime import timezone
from email.utils import parsedate_to_datetime
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
import hashlib
import io
import ipaddress
import json
from pathlib import Path
import re
import sys
from urllib.parse import quote, urlsplit
from zipfile import BadZipFile, ZipFile

from mailcase_headers import summarize_authentication

MAX_BYTES = 2 * 1024 * 1024
MAX_PARTS = 64
MAX_DEPTH = 12
MAX_TEXT_PART = 96 * 1024
MAX_TEXT_TOTAL = 256 * 1024
MAX_LINKS = 100
MAX_EXAMPLES = 24
MAX_ATTACHMENT_RECORDS = 16
MAX_ZIP_MEMBERS = 100
BAIT_SUFFIXES = {'pdf','doc','docx','xls','xlsx','txt','png','jpg','jpeg','zip'}
URI = re.compile(r"""(?i)\bhttps?://[^\s<>"']+""")
LABEL = re.compile(r"(?i)^(?:https?://|www\.)")
CONTROL = re.compile(r"[\x00-\x20\x7f-\x9f]")
DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
ATTACH_TYPES = {"exe", "scr", "com", "lnk", "js", "vbs", "bat", "cmd", "ps1",
                "hta", "iso", "img", "html", "htm", "xlsm", "docm", "one"}

class InputError(ValueError):
    pass

def normalize_host(host):
    if not host:
        return None
    host = host.rstrip(".")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    return host if len(host) <= 253 and all(DNS_LABEL.fullmatch(x) for x in host.split(".")) else None

def http_info(value):
    # urllib deliberately does not validate URLs. Reject control characters and
    # ambiguous separators before it can normalize them. Never resolve a host.
    if len(value) > 2048 or CONTROL.search(value) or "\\" in value:
        return None
    try:
        u = urlsplit(value)
        if u.scheme.casefold() not in {"http", "https"} or not u.netloc or "%" in u.netloc:
            return None
        _ = u.port
        h = normalize_host(u.hostname)
        if not h:
            return None
        return h, u.username is not None or u.password is not None
    except (ValueError, UnicodeError):
        return None

def defang(host):
    return host.replace(".", "[.]").replace(":", "[:]") if host else None

def literal(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False

class Anchors(HTMLParser):
    def __init__(self, budget):
        super().__init__(convert_charrefs=True)
        self.items = []
        self.active = None
        self.ignored = []
        self.in_form = False
        self.password_form = False
        self.budget = budget
        self.truncated = False

    def finish(self):
        if self.active:
            href, label = self.active
            if len(self.items) < self.budget:
                self.items.append((href, label))
            else:
                self.truncated = True
        self.active = None

    def handle_starttag(self, tag, attrs):
        if self.ignored:
            if tag in {"script", "style", "template"}:
                self.ignored.append(tag)
            return
        if tag in {"script", "style", "template"}:
            self.ignored.append(tag)
            return
        if tag == "form":
            self.in_form = True
        if tag == "input" and self.in_form:
            field_type = next((value for key, value in attrs if key == "type"), "")
            self.password_form |= (field_type or "").strip().casefold() == "password"
        if tag == "a":
            self.finish()
            href = next((v for k, v in attrs if k == "href"), None)
            if href is not None:
                self.active = (href, "")

    def handle_endtag(self, tag):
        if self.ignored:
            if tag == self.ignored[-1]:
                self.ignored.pop()
            return
        if tag == "form":
            self.in_form = False
        if tag == "a":
            self.finish()

    def handle_data(self, data):
        if self.active and not self.ignored:
            h, t = self.active
            self.active = h, (t + data)[:4096]

@dataclass
class Report:
    outcome: str = ""
    from_host: str | None = None
    reply_to_host: str | None = None
    sender_host: str | None = None
    return_path_host: str | None = None
    authentication: str = "Not independently verified."
    mode: str = 'eml'
    header_inventory: dict = field(default_factory=dict)
    header_context: list = field(default_factory=list)
    authentication_claims: list = field(default_factory=list)
    relay_timeline: list = field(default_factory=list)
    relay_ips: list = field(default_factory=list)
    attachments: list = field(default_factory=list)
    lookup_links: list = field(default_factory=list)
    attachment_count: int = 0
    inspected_http_links: int = 0
    signals: list = field(default_factory=list)
    link_examples: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    coverage: dict = field(default_factory=dict)

def address_domain(msg, name):
    headers = msg.get_all(name, [])
    if len(headers) != 1:
        return None
    try:
        header = headers[0]
        records = header.addresses
        if header.defects or len(records) != 1 or not records[0].username:
            return None
        return normalize_host(records[0].domain)
    except (AttributeError, ValueError, UnicodeError, IndexError):
        return None


def return_path_domain(msg):
    fields = msg.get_all("Return-Path", [])
    if len(fields) != 1:
        return None
    # Return-Path uses SMTP path syntax, not the From address header class.
    match = re.fullmatch(r"<([^<>]+)>", str(fields[0]).strip())
    if not match:
        return None  # Includes the legitimate empty bounce path, <>.
    try:
        record = policy.default.header_factory("Sender", match[1])
        if record.defects or len(record.addresses) != 1 or not record.addresses[0].username:
            return None
        return normalize_host(record.addresses[0].domain)
    except (ValueError, UnicodeError, IndexError):
        return None


def file_kind(filename):
    parts = str(filename or "").replace("\\", "/").rsplit("/", 1)[-1].rstrip(". ").casefold().split(".")
    ext = parts[-1] if len(parts) > 1 and re.fullmatch("[a-z0-9]{1,12}", parts[-1]) else None
    double = bool(len(parts) > 2 and ext in ATTACH_TYPES and parts[-2] in BAIT_SUFFIXES)
    return ext, double

def attachment_record(part, filename, cue, warnings, number):
    ext, double = file_kind(filename)
    mime = part.get_content_type()
    if len(mime) > 127 or not re.fullmatch(r"[a-z0-9.+-]+/[a-z0-9.+-]+", mime):
        mime = "application/octet-stream"
    record = {"mime": mime, "extension": ext, "size_bytes": None, "sha256": None, "zip": None, "recognized_signature": None}
    if ext in ATTACH_TYPES:
        cue("active_attachment_type", "Attachment extension is associated with active content; it was not opened or executed.", attachment=number, extension=ext)
    if double:
        cue("misleading_double_extension", "A common document or media suffix precedes an active-content extension.", attachment=number, extension=ext, preceding_document_suffix=True)
    if part.is_multipart() or part.get_content_maintype() == "message":
        return record  # Never inspect embedded files or attached messages.
    data = part.get_payload(decode=True)
    if data is None or part.defects:
        warnings.add("Attachment decoding was incomplete; no hash reported for that part.")
        return record
    record["size_bytes"] = len(data)
    record["sha256"] = hashlib.sha256(data).hexdigest()
    magic = next((kind for prefix, kind in (
        (b"%PDF-", "pdf"), (b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"),
        (b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpeg"),
        (b"GIF87a", "gif"), (b"GIF89a", "gif"),
    ) if data.startswith(prefix)), None)
    record["recognized_signature"] = magic
    expected = {"pdf":"pdf", "zip":"zip", "png":"png", "jpg":"jpeg", "jpeg":"jpeg", "gif":"gif"}.get(ext)
    if magic and expected and magic != expected:
        cue("attachment_signature_differs", "A recognized file prefix disagrees with the declared extension. This check does not validate the file.", attachment=number, extension=ext, prefix=magic)
    mime_signature = {"application/pdf":"pdf", "application/zip":"zip", "image/png":"png",
                      "image/jpeg":"jpeg", "image/gif":"gif"}.get(mime)
    if magic and mime_signature and magic != mime_signature:
        cue("attachment_mime_signature_differs", "A recognized file prefix disagrees with the specific declared MIME type. The bytes were not opened or executed.", attachment=number, declared_mime=mime, prefix=magic)
    looks_zip = ext == "zip" or mime == "application/zip" or data.startswith((b"PK\x03\x04", b"PK\x05\x06"))
    if looks_zip:
        try:
            with ZipFile(io.BytesIO(data)) as archive:
                infos = archive.infolist()  # Central-directory metadata only. Never read or extract members.
                sample = infos[:MAX_ZIP_MEMBERS]
                summary = {"members_total": len(infos), "members_checked": len(sample),
                           "encrypted_members": 0, "active_type_members": 0, "nested_archives": 0}
                for member in sample:
                    if member.is_dir():
                        continue
                    suffix, _ = file_kind(member.filename)
                    summary["encrypted_members"] += bool(member.flag_bits & 1)
                    summary["active_type_members"] += suffix in ATTACH_TYPES
                    summary["nested_archives"] += suffix in {"zip","7z","rar","iso","img"}
                if summary["encrypted_members"]:
                    cue("zip_encrypted_members", "ZIP metadata marks some members as encrypted; nothing was decrypted.", attachment=number, encrypted_members=summary["encrypted_members"])
                if summary["active_type_members"]:
                    cue("zip_active_type_members", "ZIP metadata lists extensions associated with active content.", attachment=number, active_type_members=summary["active_type_members"])
                if summary["nested_archives"]:
                    warnings.add("Nested archives were identified by filename only; contents were not inspected.")
                if len(infos) > MAX_ZIP_MEMBERS:
                    warnings.add("ZIP member review was limited to the first 100 entries.")
                record["zip"] = summary
        except (BadZipFile, OSError, UnicodeError, ValueError, NotImplementedError):
            warnings.add("ZIP directory could not be read; archive content was not inspected.")
    return record

def relay_timeline(msg):
    """Newest 20 fields, presented bottom-up in claimed transit order."""
    fields = msg.get_all("Received", [])[:20]
    rows = []
    previous = None
    for position, value in reversed(list(enumerate(fields, start=1))):
        instant = None
        value = str(value)
        if len(value) <= 2048 and ";" in value:
            # Discard one simple ASCII comment before locating the date delimiter.
            value = re.sub(r"[ \t]*\([A-Za-z0-9 ._+:/;\-]{0,64}\)[ \t]*$", "", value)
            suffix = value.rsplit(";", 1)[1].strip() if ";" in value else ""
            # Require an explicit numeric offset. -0000 denotes unknown zone.
            if re.fullmatch(r"(?:[A-Za-z]{3},\s+)?\d{1,2}\s+[A-Za-z]{3}\s+\d{4}\s+\d{2}:\d{2}(?::\d{2})?\s+[+-]\d{4}", suffix) and not suffix.endswith("-0000"):
                try:
                    if int(suffix[-2:]) < 60 and int(suffix[-4:-2]) < 24:
                        instant = parsedate_to_datetime(suffix).astimezone(timezone.utc)
                except (ValueError, TypeError, OverflowError):
                    pass
        rows.append({"header_position": position, "verified": False,
                     "utc": instant.isoformat() if instant else None,
                     "delta_seconds": int((instant - previous).total_seconds()) if instant and previous else None})
        previous = instant
    return rows


def relay_addresses(msg):
    found = []
    for field in msg.get_all("Received", [])[:20]:
        before_semicolon = str(field).split(";", 1)[0]
        for token in re.findall(r"\[([0-9A-Fa-f:.]{2,45})\]", before_semicolon):
            try:
                ip = ipaddress.ip_address(token)
            except ValueError:
                continue
            if ip not in found:
                found.append(ip)
            if len(found) >= 12:
                return found
    return found

def parse_brand(spec):
    name, sep, host = spec.partition("=")
    host = normalize_host(host.strip())
    if not sep or not host or not name.strip() or len(name) > 80 or literal(host):
        raise ValueError("Use BRAND=example.test with a valid domain.")
    return name.strip().casefold(), host

def has_brand_mismatch(msg, sender, brands):
    if not sender:
        return False
    try:
        headers = msg.get_all("From", [])
        display = headers[0].addresses[0].display_name.casefold()
    except (AttributeError, ValueError, UnicodeError, IndexError):
        return False
    for name, host in brands:
        if re.search(r"(?<!\w)" + re.escape(name) + r"(?!\w)", display):
            if sender != host and not sender.endswith("." + host):
                return True
    return False

NEXT_STEPS = {
    "reply_host_differs": "Confirm the expected reply address using a known contact directory.",
    "configured_brand_host_differs": "Check the configured brand domain and any documented sending delegates.",
    "visible_link_host_differs": "Compare the displayed and destination hosts with the expected service directory.",
    "link_userinfo_present": "Identify the destination host after the credential separator and compare it with the expected service.",
    "link_uses_ip": "Check whether this service normally uses a numeric address.",
    "link_has_idn": "Compare the encoded host with the approved domain spelling.",
    "html_password_form": "Confirm the expected sign-in workflow through a known service contact.",
    "active_attachment_type": "Confirm the expected attachment type with the sender through a known channel.",
    "misleading_double_extension": "Compare the final extension with the type the sender was expected to provide.",
    "attachment_signature_differs": "Compare the recognized prefix and declared extension against the expected file format.",
    "attachment_mime_signature_differs": "Compare the recognized prefix and MIME declaration against the expected file format.",
    "zip_encrypted_members": "Check whether the expected archive should contain encrypted entries.",
    "zip_active_type_members": "Check whether active-content members are expected for this archive.",
}

def analyze(raw, *, headers_only=False, brands=(), show_relays=False, lookup_links=False):
    if len(raw) > MAX_BYTES:
        raise InputError("Input exceeds the 2 MiB limit.")
    if not raw:
        raise InputError("Input is empty.")
    try:
        if headers_only:
            raw = re.split(rb'\r?\n\r?\n', raw, 1)[0] + b'\n\n'
        msg = BytesParser(policy=policy.default).parsebytes(raw, headersonly=headers_only)
        result = Report(mode='headers' if headers_only else 'eml')
        coverage = result.coverage = {
            "body_and_attachments": "not scanned" if headers_only else "scanned within limits",
            "mime_parts_visited": 0, "text_parts_checked": 0, "text_bytes_checked": 0,
            "link_candidates": 0, "rejected_http_candidates": 0, "relative_html_links_not_resolved": 0,
            "embedded_or_encrypted_parts_skipped": 0, "unclassified_parts_skipped": 0,
        }
        cues, warnings = {}, set()
        def cue(code, explanation, **observation):
            if code not in cues:
                cues[code] = {"code": code, "explanation": explanation, "observations": [],
                              "observations_seen": 0, "next_step": NEXT_STEPS[code]}
                result.signals.append(cues[code])
            finding = cues[code]
            finding["observations_seen"] += 1
            if len(finding["observations"]) < 3:
                finding["observations"].append(observation)
        sender = address_domain(msg, "From")
        reply = address_domain(msg, "Reply-To")
        result.from_host, result.reply_to_host = defang(sender), defang(reply)
        result.sender_host = defang(address_domain(msg, "Sender"))
        result.return_path_host = defang(return_path_domain(msg))
        if result.return_path_host and result.return_path_host != result.from_host and result.from_host:
            result.header_context.append("Return-Path differs from From. This is common with mailing services; it is not an authentication result.")
        if not sender:
            warnings.add("Missing, ambiguous or invalid From header.")
        if msg.get_all("Reply-To", []) and not reply:
            warnings.add("Ambiguous or invalid Reply-To header.")
        if sender and reply and sender != reply:
            cue("reply_host_differs", "From and Reply-To use different exact hosts; legitimate services may do this.", from_host=result.from_host, reply_to_host=result.reply_to_host)
        auth_fields = msg.get_all("Authentication-Results", [])
        if auth_fields:
            result.authentication = "Header present. Claims are untrusted without a known receiving mail system."
            result.authentication_claims, skipped = summarize_authentication(auth_fields, normalize_host, defang)
            if skipped:
                warnings.add("Some Authentication-Results fields were unsupported or beyond the review limit.")
        elif msg.get_all("Received-SPF", []) or msg.get_all("DKIM-Signature", []):
            result.authentication = "Authentication-related fields present. No verification was performed."

        result.header_inventory = {
            name: len(msg.get_all(name, [])) for name in
            ("From","Reply-To","Return-Path","Received","Authentication-Results","DKIM-Signature","Received-SPF","Message-ID",
             "Date","Sender","List-ID","List-Unsubscribe","Auto-Submitted","ARC-Seal","ARC-Authentication-Results")
        }
        for name in ("From", "Reply-To", "Return-Path", "Sender", "Message-ID", "Date"):
            if result.header_inventory[name] > 1:
                warnings.add(f"Multiple {name} fields; confirm the original message in the mail system.")
        if result.header_inventory["List-ID"] or result.header_inventory["List-Unsubscribe"]:
            result.header_context.append("Mailing-list headers are present. Legitimate lists may rewrite reply addresses; these headers do not establish legitimacy.")
        if result.header_inventory["ARC-Seal"] or result.header_inventory["ARC-Authentication-Results"]:
            result.header_context.append("ARC fields are present. Forwarding can change authentication results; Mailcase did not validate ARC.")
        if result.header_inventory["Auto-Submitted"]:
            result.header_context.append("Auto-Submitted is present. It is a clue about automation, not evidence of identity.")
        for method in ("spf", "dkim", "dmarc"):
            values = {value for field in result.authentication_claims for value in field["claims"].get(method, [])}
            if "pass" in values and values.intersection({"fail", "softfail", "permerror"}):
                result.header_context.append(f"Mixed {method.upper()} claims. Different hops or identities can report different results; confirm at the receiving gateway.")
        if has_brand_mismatch(msg, sender, brands):
            cue("configured_brand_host_differs", "The From display name matches a configured brand, but its host is outside that brand's domain.", from_host=result.from_host, configured_domain_match=False)
        result.relay_timeline = relay_timeline(msg)
        if show_relays or lookup_links:
            relays = relay_addresses(msg)
            result.relay_ips = [defang(str(ip)) for ip in relays]
            if relays:
                warnings.add("Received header IPs are unverified relay hints, not confirmed sender addresses.")
            if lookup_links:
                result.lookup_links.extend(
                    "https://www.virustotal.com/gui/ip-address/" + quote(str(ip), safe=":")
                    for ip in relays if ip.is_global
                )
        budget = MAX_TEXT_TOTAL
        candidates = []
        checked = 0
        stack = [] if headers_only else [(msg, 0)]
        while stack:
            part, depth = stack.pop()
            checked += 1
            if checked > MAX_PARTS:
                warnings.add("MIME part limit reached; review is partial.")
                break
            coverage["mime_parts_visited"] += 1
            if depth > MAX_DEPTH:
                warnings.add("MIME nesting limit reached; review is partial.")
                continue
            if part.defects:
                warnings.add("Malformed MIME or message structure encountered.")
            filename = part.get_filename()
            kind = part.get_content_type()
            encrypted = (kind == "multipart/encrypted" or
                         (kind in {"application/pkcs7-mime", "application/x-pkcs7-mime"}
                          and str(part.get_param("smime-type") or "").casefold() == "enveloped-data"))
            if encrypted or part.get_content_maintype() == "message":
                coverage["embedded_or_encrypted_parts_skipped"] += 1
                warnings.add("Embedded messages or encrypted MIME content were not opened; review is partial.")
                if encrypted:
                    continue
            if part.get_content_disposition() == "attachment" or filename or part.get_content_maintype() == "message":
                result.attachment_count += 1
                if len(result.attachments) < MAX_ATTACHMENT_RECORDS:
                    record = attachment_record(part, filename, cue, warnings, result.attachment_count)
                    result.attachments.append(record)
                    if lookup_links and record["sha256"]:
                        result.lookup_links.append("https://www.virustotal.com/gui/file/" + record["sha256"])
                else:
                    warnings.add("Attachment evidence limited to the first 16 records; additional payloads not examined.")
                continue
            if part.is_multipart():
                stack.extend((child, depth + 1) for child in reversed(list(part.iter_parts())))
                continue
            if kind not in {"text/plain", "text/html"}:
                # Signatures are metadata; no independent signature verification is claimed.
                if kind not in {"application/pgp-signature", "application/pkcs7-signature", "application/x-pkcs7-signature"}:
                    coverage["unclassified_parts_skipped"] += 1
                    warnings.add("Unsupported MIME body parts were not inspected; review is partial.")
                continue
            if budget < 1 or len(candidates) + coverage["relative_html_links_not_resolved"] >= MAX_LINKS:
                warnings.add("Text or link limit reached; review is partial.")
                continue
            payload = part.get_payload(decode=True) or b""
            if part.defects:
                warnings.add("Malformed MIME or message structure encountered.")
            cap = min(budget, MAX_TEXT_PART)
            if len(payload) > cap:
                warnings.add("Decoded text limit reached; review is partial.")
            payload = payload[:cap]
            budget -= len(payload)
            coverage["text_parts_checked"] += 1
            coverage["text_bytes_checked"] += len(payload)
            try:
                body = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
            except (LookupError, UnicodeError):
                warnings.add("Unknown text encoding; decoded as UTF-8.")
                body = payload.decode("utf-8", errors="replace")
            if "\ufffd" in body:
                warnings.add("Some body text could not be decoded cleanly.")
            remaining = MAX_LINKS - len(candidates) - coverage["relative_html_links_not_resolved"]
            if kind == "text/html":
                parser = Anchors(remaining)
                try:
                    parser.feed(body)
                    parser.close()
                    parser.finish()
                except (AssertionError, ValueError):
                    warnings.add("Some HTML markup could not be parsed; review is partial.")
                for href, label in parser.items:
                    if not href or href.startswith("#"):
                        continue
                    if href.startswith("//"):
                        # The authority can be analyzed statically; the protocol is not inferred.
                        candidates.append(("https:" + href, label))
                    elif re.match(r"(?i)^\s*[a-z][a-z0-9+.-]*:", href):
                        candidates.append((href, label))
                    else:
                        coverage["relative_html_links_not_resolved"] += 1
                if parser.password_form:
                    cue("html_password_form", "The HTML contains a form with a password input. It was not rendered or submitted.", mime_part=checked, password_input_in_form=True)
                if parser.truncated:
                    warnings.add("Link limit reached; review is partial.")
            else:
                for i, match in enumerate(URI.finditer(body)):
                    if i >= remaining:
                        warnings.add("Link limit reached; review is partial.")
                        break
                    candidates.append((match[0].rstrip(".,;!)]}"), ""))

        coverage["link_candidates"] = len(candidates) + coverage["relative_html_links_not_resolved"]
        if coverage["relative_html_links_not_resolved"]:
            warnings.add("Relative HTML links have no verified base and were not resolved.")
        shown = set()
        for href, label in candidates:
            if not href or not re.match(r"(?i)^\s*https?:", href):
                continue
            destination = http_info(href)
            if not destination:
                coverage["rejected_http_candidates"] += 1
                warnings.add("An HTTP(S) link could not be parsed unambiguously.")
                continue
            result.inspected_http_links += 1
            host, has_userinfo = destination
            shown_host = None
            label = label.strip()
            if LABEL.match(label) and not re.search(r"\s", label):
                labeled = http_info("https://" + label if label.lower().startswith("www.") else label)
                shown_host = labeled[0] if labeled else None
            if shown_host and shown_host != host:
                cue("visible_link_host_differs", "The URL-like label in the HTML markup names a different exact host from its target.", target_host=defang(host), label_host=defang(shown_host))
            if has_userinfo:
                cue("link_userinfo_present", "A link contains user-information before the destination host; that data was redacted.", target_host=defang(host), userinfo_present=True)
            if literal(host):
                cue("link_uses_ip", "A link targets a literal IP address instead of a DNS name.", target_host=defang(host))
            if any(x.startswith("xn--") for x in host.split(".")):
                cue("link_has_idn", "A link host uses an encoded internationalized name. This can be legitimate.", target_host=defang(host))
            pair = defang(host), defang(shown_host)
            if pair not in shown and len(result.link_examples) < MAX_EXAMPLES:
                shown.add(pair)
                result.link_examples.append({"target_host": pair[0], "label_host": pair[1]})
        result.lookup_links = list(dict.fromkeys(result.lookup_links))
        result.warnings = sorted(warnings)
        if warnings and not headers_only:
            coverage["body_and_attachments"] = "review has warnings"
        if result.signals:
            result.outcome = "Review suggested"
        elif result.warnings:
            result.outcome = "Review incomplete — see warnings"
        else:
            result.outcome = "No tested indicators found"
        return result
    except (ValueError, UnicodeError, RecursionError, IndexError, TypeError) as exc:
        raise InputError("Message could not be parsed within the supported format.") from exc

def report_dict(report):
    """One versioned JSON format for the CLI and local workbench."""
    return {"schema_version": 1, **asdict(report)}

def format_text(r):
    lines = [f"MAILCASE TRIAGE | {r.outcome}", "Local heuristics only. This is not a phishing verdict.",
             f"From host: {r.from_host or 'unavailable'} | Reply-To host: {r.reply_to_host or 'not available'}",
             f"Mode: {r.mode} | HTTP(S) links inspected: {r.inspected_http_links} | Attachment parts: {r.attachment_count}",
             f"Authentication: {r.authentication}"]
    if r.sender_host or r.return_path_host:
        lines.append(f"Sender field host: {r.sender_host or 'not available'} | Return-Path host: {r.return_path_host or 'not available'}")
    if r.coverage and r.mode != "headers":
        c = r.coverage
        lines.append(f"Coverage: {c['mime_parts_visited']} MIME parts visited, {c['text_parts_checked']} text parts checked, {c['rejected_http_candidates']} HTTP(S) candidates rejected, {c['relative_html_links_not_resolved']} relative HTML links unresolved.")
        if c["embedded_or_encrypted_parts_skipped"] or c["unclassified_parts_skipped"]:
            lines.append(f"  Not inspected: {c['embedded_or_encrypted_parts_skipped']} embedded/encrypted parts; {c['unclassified_parts_skipped']} unsupported MIME parts.")
    if r.mode == "headers":
        lines.append("Scope: headers only. Body links and attachments were NOT inspected.")
    for claim in r.authentication_claims:
        reported = ", ".join(f"{k.upper()}={','.join(v)}" for k,v in claim["claims"].items())
        lines.append(f"  Unverified claim from {claim['reported_by']}: {reported or 'no supported results'}")
    for note in r.header_context:
        lines.append(f"  Context: {note}")
    if r.relay_timeline:
        lines.append(f"Unverified Received timeline: {len(r.relay_timeline)} of {r.header_inventory['Received']} fields, bottom-up. Times and clock differences are claims in the message headers.")
    for row in r.relay_timeline:
        delta = row["delta_seconds"]
        lines.append(f"  Field {row['header_position']} | UTC {row['utc'] or 'unavailable'} | delta {str(delta) + ' s' if delta is not None else 'unavailable'}")
    for s in r.signals:
        lines.append(f"- {s['code']}: {s['explanation']}")
        for obs in s["observations"]:
            lines.append("  Observed: " + ", ".join(f"{key}={value}" for key, value in obs.items()))
        if s["observations_seen"] > len(s["observations"]):
            lines.append(f"  Showing first three of {s['observations_seen']} observations.")
        lines.append("  Next step: " + s["next_step"])
    for w in r.warnings:
        lines.append(f"! {w}")
    for l in r.link_examples:
        lines.append(f"  Link host: {l['target_host']}" + (f" | Label host: {l['label_host']}" if l["label_host"] else ""))
    lines.append("Headers present: " + ", ".join(f"{k}={v}" for k,v in r.header_inventory.items() if v))
    for a in r.attachments:
        size = f"{a['size_bytes']} bytes" if a["size_bytes"] is not None else "size unavailable"
        lines.append(f"  Attachment: {a['mime']} | .{a['extension'] or '?'} | {size} | SHA-256: {a['sha256'] or 'not available'}")
        if a["recognized_signature"]:
            lines.append(f"  Recognized file prefix: {a['recognized_signature']} (not file validation)")
        if a["zip"]:
            z = a["zip"]
            lines.append(f"  ZIP entries: {z['members_checked']}/{z['members_total']} checked | encrypted: {z['encrypted_members']} | active type: {z['active_type_members']} | nested: {z['nested_archives']}")
    for ip in r.relay_ips:
        lines.append("  Unverified relay IP: " + ip)
    if r.lookup_links:
        lines.append("Manual lookups only. Following a link discloses that indicator to the provider.")
        lines.extend("  " + link for link in r.lookup_links)
    return "\n".join(lines)

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("eml", type=Path, help="A local .eml or text file")
    parser.add_argument("--headers-only", action="store_true", help="Inspect header metadata only; skip body and attachments")
    parser.add_argument("--brand", action="append", default=[], type=parse_brand, help="Optional BRAND=expected.example.test; repeatable")
    parser.add_argument("--show-relay-ips", action="store_true", help="Show defanged unverified IP hints from Received headers")
    parser.add_argument("--lookup-links", action="store_true", help="Print optional manual VirusTotal links; never opens them")
    parser.add_argument("--json", action="store_true", help="Print sanitized JSON")
    args = parser.parse_args(argv)
    try:
        if not args.eml.is_file():
            raise InputError("Choose a regular local .eml file.")
        with args.eml.open("rb") as handle:
            data = handle.read(MAX_BYTES + 1)
        report = analyze(data, headers_only=args.headers_only, brands=args.brand,
                         show_relays=args.show_relay_ips, lookup_links=args.lookup_links)
    except OSError:
        print("Input could not be read.", file=sys.stderr)
        return 2
    except InputError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(report_dict(report), indent=2) if args.json else format_text(report))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
