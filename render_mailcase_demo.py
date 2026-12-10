"""Render the two recorded fictional demo runs. Optional Pillow dev dependency."""
from pathlib import Path
import textwrap
import subprocess
import sys
from PIL import Image, ImageDraw, ImageFont

root = Path(__file__).resolve().parent
fonts = Path("/usr/share/fonts/truetype/dejavu")
font = lambda name, size: ImageFont.truetype(str(fonts / name), size)
headline = font("DejaVuSans-Bold.ttf", 69)
sub = font("DejaVuSans.ttf", 24)
label = font("DejaVuSans-Bold.ttf", 24)
mono = font("DejaVuSansMono.ttf", 19)
footer = font("DejaVuSans.ttf", 17)
panels = []
for file, cmd, name, accent in [
    ("plain-demo.txt","python3 mailcase.py fixtures/plain.eml","01  ORDINARY FIXTURE","#66E1C2"),
    ("review-demo.txt","python3 mailcase.py fixtures/needs-review.eml","02  REVIEW FIXTURE","#FFD17A"),
]:
    rows = []
    fixture = "plain.eml" if file.startswith("plain") else "needs-review.eml"
    actual = subprocess.check_output([sys.executable, str(root / "mailcase.py"), str(root / "fixtures" / fixture)], text=True)
    for line in actual.splitlines():
        rows.extend(textwrap.wrap(line, width=90, subsequent_indent="    ") or [""])
    panels.append((cmd, name, accent, rows))

W = 1180
height = 220 + sum(143 + 27*len(rows) for _,_,_,rows in panels) + 55
im = Image.new("RGB", (W, height), "#0A1626")
d = ImageDraw.Draw(im)
d.rounded_rectangle((50,42,354,80), 15, fill="#1E3549")
d.text((66,52),"EMAIL TRIAGE  /  LOCAL CLI", font=footer, fill="#82ECDB")
d.text((47,96),"Mailcase Triage", font=headline, fill="#F2F7FF")
d.text((53,177),"Two synthetic messages. Same tool. Different review signals.",font=sub, fill="#BDD0DF")
y=226
for command,name,accent,rows in panels:
    h=114+27*len(rows)
    d.rounded_rectangle((50,y,W-50,y+h), 21, fill="#15283A", outline="#344C60", width=2)
    d.text((74,y+20),name,font=label,fill=accent)
    d.text((74,y+58),"$ "+command,font=mono,fill="#ABC9F1")
    for i,line in enumerate(rows):
        d.text((74,y+92+27*i),line,font=mono,fill="#F0F5FC" if i else accent)
    y+=h+29
d.text((53,height-45),"Rendered from local command output. Reserved domains and fictional inputs only.",font=footer,fill="#A5BECE")
im.save(root / "mailcase-demo.png")
