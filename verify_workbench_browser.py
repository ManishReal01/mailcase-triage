"""Optional headless QA. Use only the checked-in synthetic fixtures."""
from pathlib import Path
import json
import threading
import os
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright
from mailcase_web import LocalServer

ROOT = Path(__file__).resolve().parent

def verify(browser_executable=None):
    requests = []
    blocked = []
    errors = []
    with LocalServer(0) as server, sync_playwright() as pw:
        runner = threading.Thread(target=server.serve_forever, daemon=True)
        runner.start()
        browser = None
        try:
            opts = {"headless":True}
            if browser_executable:
                opts["executable_path"] = browser_executable
            browser = pw.chromium.launch(**opts)
            context = browser.new_context(viewport={"width":1330,"height":920}, device_scale_factor=1,
                                          accept_downloads=True)
            route_origin = urlsplit(server.origin).netloc
            def route_guard(route):
                target = urlsplit(route.request.url)
                if target.scheme == "http" and target.netloc == route_origin:
                    return route.continue_()
                blocked.append(route.request.url)
                return route.abort()
            context.route("**/*", route_guard)
            page = context.new_page()
            page.on("request", lambda request: requests.append(request.url))
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(server.origin, wait_until="networkidle")
            expect(page.get_by_role("heading",name="Mailcase Triage.")).to_be_visible()

            # Actual file selection, not just the demo button.
            page.locator("#eml").set_input_files(str(ROOT/"zip-training.eml"))
            page.get_by_role("button",name="Analyze file",exact=True).click()
            expect(page.locator("#status")).to_have_text("Review suggested")
            expect(page.locator("#source")).to_contain_text("Local upload")
            findings = page.locator("#findings")
            expect(findings).to_contain_text("ZIP entries: 2/2 checked | encrypted: 0 | active type: 1")
            expect(findings).to_contain_text("SHA-256:")
            expect(page.locator("#attachment-count")).to_have_text("1")
            assert not findings.get_by_role("link").count()
            page.screenshot(path=str(ROOT/"evidence-zip.png"),full_page=True,animations="disabled")
            with page.expect_download() as downloaded:
                page.get_by_role("button",name="Export JSON",exact=True).click()
            fixture_export = downloaded.value
            assert fixture_export.suggested_filename == "mailcase-evidence.json"
            exported = Path(fixture_export.path()).read_text()
            report = json.loads(exported)
            assert report["schema_version"] == 1
            assert report["attachments"][0]["zip"]["members_checked"] == 2
            assert "Synthetic ZIP evidence fixture" not in exported and "training@example.test" not in exported
            assert "placeholder.pdf.js" not in exported
            print("PASS actual .eml upload → ZIP counts and hash → sanitized JSON download")
            page.locator("#eml").set_input_files([])

            # Actual pasted text, using a synthetic fixture's header block only.
            raw=(ROOT/"fixtures"/"needs-review.eml").read_text().split("\n\n",1)[0]
            page.locator("#headers").fill(raw)
            page.get_by_role("button",name="Analyze headers",exact=True).click()
            expect(page.locator("#source")).to_have_text("Pasted headers · attachments not inspected")
            expect(page.locator("#link-count")).to_have_text("0")
            expect(page.locator("#attachment-count")).to_have_text("0")
            expect(findings).to_contain_text("Mode: headers")
            # Clear the pasted textbox after the verified result, so a public screenshot is a clean evidence view.
            page.locator("#headers").fill("")
            page.screenshot(path=str(ROOT/"evidence-headers.png"),full_page=True,animations="disabled")
            print("PASS pasted headers → no body links or attachments")

            page.get_by_role("button",name="Routine mail",exact=True).click()
            expect(page.locator("#status")).to_have_text("No tested indicators found")
            expect(page.locator("#signal-count")).to_have_text("0")
            page.screenshot(path=str(ROOT/"evidence-routine.png"),full_page=True,animations="disabled")
            print("PASS routine demo → bounded no-indicators outcome")

            page.get_by_role("button",name="Review signals",exact=True).click()
            expect(page.locator("#status")).to_have_text("Review suggested")
            expect(findings).to_contain_text("visible_link_host_differs")
            page.get_by_role("button",name="Mailing-list lookalike",exact=True).click()
            expect(page.locator("#source")).to_contain_text("Mailing-list lookalike")
            expect(findings).to_contain_text("Mixed DMARC claims")
            expect(findings).to_contain_text("Mailing-list headers are present")
            expect(findings).not_to_contain_text("192[.]0[.]2[.]40")
            page.screenshot(path=str(ROOT/"evidence-list.png"),full_page=True,animations="disabled")
            page.get_by_role("checkbox",name="Include defanged relay IP hints in the report").check()
            page.get_by_role("button",name="Mailing-list lookalike",exact=True).click()
            expect(findings).to_contain_text("Unverified relay IP: 192[.]0[.]2[.]40")
            print("PASS mailing-list lookalike → conflicting claims in context; relay hints opt-in")
            assert not blocked, blocked
            assert all(urlsplit(u).netloc == route_origin for u in requests), requests
            assert not errors, errors
            print(f"PASS {len(requests)} browser requests, all loopback; no page exceptions")
            context.close()
        finally:
            if browser:
                browser.close()
            server.shutdown()
            runner.join(timeout=5)

if __name__ == "__main__":
    verify(os.environ.get("CHROMIUM_BIN"))
