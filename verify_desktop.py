"""Optional Tk smoke check. Uses a display and only the checked-in fixtures."""
from pathlib import Path
import tkinter as tk
from tkinter import ttk
from unittest.mock import patch

import mailcase_gui

ROOT = Path(__file__).resolve().parent

def widgets(widget):
    for child in widget.winfo_children():
        yield child
        yield from widgets(child)

def verify():
    def exercise(app):
        app.update_idletasks()
        try:
            children = tuple(widgets(app))
            buttons = {str(w.cget("text")): w for w in children if isinstance(w, ttk.Button)}
            editors = [w for w in children if isinstance(w, tk.Text)]
            header, report = editors
            buttons["Choose .eml"].invoke()
            output = report.get("1.0", "end-1c")
            assert "ZIP entries: 2/2 checked" in output and "SHA-256:" in output
            header.insert("1.0", (ROOT / "list-forward.eml").read_text().split("\n\n", 1)[0])
            buttons["Analyze pasted headers"].invoke()
            output = report.get("1.0", "end-1c")
            assert "Mixed DMARC claims" in output and "NOT inspected" in output
            buttons["Clear"].invoke()
            assert not header.get("1.0", "end-1c") and not report.get("1.0", "end-1c")
            print("PASS Tk file selection callback, ZIP evidence, header paste and Clear (synthetic inputs)")
        finally:
            app.destroy()
    with patch.object(tk.Tk, "mainloop", exercise), patch.object(
        mailcase_gui.filedialog, "askopenfilename", return_value=str(ROOT / "zip-training.eml")
    ):
        mailcase_gui.main()

if __name__ == "__main__":
    verify()
