"""Rebuild the inert ZIP training message; no real mail or executable payloads."""
from contextlib import redirect_stdout
from email import policy
from email.message import EmailMessage
from io import BytesIO
from pathlib import Path
from zipfile import ZIP_STORED, ZipFile, ZipInfo

def build():
    work = BytesIO()
    with ZipFile(work, "w") as archive:
        for name, payload in [
            ("placeholder.pdf.js", b"FICTIONAL TRAINING TEXT ONLY; not JavaScript.\n"),
            ("notes.txt", b"Fictional example. No real messages or files.\n"),
        ]:
            member = ZipInfo(name, date_time=(2026,1,1,0,0,0))
            member.compress_type = ZIP_STORED
            archive.writestr(member, payload)
    msg = EmailMessage(policy=policy.SMTP)
    msg["From"] = "Training Desk <training@example.test>"
    msg["Reply-To"] = "Sample Inbox <sample@reply.invalid>"
    msg["To"] = "Analyst <analyst@example.test>"
    msg["Subject"] = "Synthetic ZIP evidence fixture"
    msg["Authentication-Results"] = "fixture.invalid; dmarc=pass header.from=example.test"
    msg.set_content("Fictional evidence for an offline demo. No real attachment.")
    msg.add_attachment(work.getvalue(), maintype="application", subtype="zip", filename="training.zip")
    msg.set_boundary("MAILCASE-SYNTHETIC-ZIP-v3")
    return msg.as_bytes()

if __name__ == "__main__":
    Path(__file__).with_name("zip-training.eml").write_bytes(build())
