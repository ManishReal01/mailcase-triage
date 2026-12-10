"""Optional local desktop frontend. Does not host a server or open links."""
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, ttk

from mailcase import MAX_BYTES, InputError, analyze, format_text, parse_brand

def main():
    app = tk.Tk()
    app.title("Mailcase Triage")
    app.minsize(720, 590)
    frame = ttk.Frame(app, padding=16)
    frame.pack(fill="both", expand=True)
    ttk.Label(frame, text="Mailcase Triage", font=("TkDefaultFont", 21, "bold")).pack(anchor="w")
    ttk.Label(frame, text="Local email evidence review · no uploads, links or attachment execution").pack(anchor="w", pady=(4, 12))
    bar = ttk.Frame(frame)
    bar.pack(fill="x")
    brands = ttk.Entry(bar, width=34)
    ttk.Label(bar, text="Optional brand rule:").pack(side="left", padx=(0, 6))
    brands.pack(side="left", padx=(0, 10))
    relay = tk.BooleanVar(value=False)
    ttk.Checkbutton(bar, text="Show unverified relay IPs", variable=relay).pack(side="left")
    ttk.Label(frame, text="Paste raw headers below, or choose a local .eml file.").pack(anchor="w", pady=(12,4))
    headers = tk.Text(frame, height=6, wrap="word", undo=False)
    headers.pack(fill="x")
    controls = ttk.Frame(frame)
    controls.pack(fill="x", pady=10)
    report = tk.Text(frame, height=15, wrap="word", state="disabled")
    report.pack(fill="both", expand=True)

    def show(text):
        report.configure(state="normal")
        report.delete("1.0", "end")
        report.insert("1.0", text)
        report.configure(state="disabled")

    def run(data, header_only=False):
        try:
            rules = [parse_brand(brands.get())] if brands.get().strip() else []
            show(format_text(analyze(data, headers_only=header_only, brands=rules, show_relays=relay.get())))
        except (InputError, ValueError) as exc:
            show(str(exc))

    def choose_file():
        path = filedialog.askopenfilename(filetypes=[("Email files", "*.eml"), ("All files", "*")])
        if not path:
            return
        try:
            selected = Path(path)
            if not selected.is_file():
                raise OSError()
            with selected.open("rb") as handle:
                run(handle.read(MAX_BYTES + 1))
        except OSError:
            show("The selected file could not be read.")

    ttk.Button(controls, text="Choose .eml", command=choose_file).pack(side="left")
    ttk.Button(controls, text="Analyze pasted headers",
               command=lambda: run(headers.get("1.0", "end-1c").encode("utf-8"), True)).pack(side="left", padx=8)
    def clear():
        headers.delete("1.0","end")
        show("")
    ttk.Button(controls,text="Clear",command=clear).pack(side="right")
    app.mainloop()

if __name__ == "__main__":
    main()
