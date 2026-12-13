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
            page.locator("summary").click()
            expect(findings).to_contain_text("ZIP entries: 2/2 checked | encrypted: 0 | active type: 1")
            expect(findings).to_contain_text("SHA-256:")
            expect(page.locator("#attachment-count")).to_have_text("1")
            assert not findings.get_by_role("link").count()
            if os.environ.get("REFRESH_LEGACY_SCREENSHOTS") == "1":
                page.screenshot(path=str(ROOT/"evidence-zip.png"),full_page=True,animations="disabled")
            with page.expect_download() as downloaded:
                page.get_by_role("button",name="Export JSON",exact=True).click()
            fixture_export = downloaded.value
            assert fixture_export.suggested_filename == "mailcase-evidence.json"
            exported = Path(fixture_export.path()).read_text()
            report = json.loads(exported)
            archive_signal = next(s for s in report["signals"] if s["code"] == "zip_active_type_members")
            assert archive_signal["observations"] == [{"attachment": 1, "active_type_members": 1}]
            expect(findings).to_contain_text(archive_signal["next_step"])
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
            expect(page.locator("#link-count")).to_have_text("—")
            expect(page.locator("#attachment-count")).to_have_text("—")
            expect(findings).to_contain_text("Mode: headers")
            # Clear the pasted textbox after the verified result, so a public screenshot is a clean evidence view.
            # Editing the input now invalidates a previous result.
            if os.environ.get("REFRESH_LEGACY_SCREENSHOTS") == "1":
                page.screenshot(path=str(ROOT/"evidence-headers.png"),full_page=True,animations="disabled")
            print("PASS pasted headers → no body links or attachments")

            page.get_by_role("button",name="Routine mail",exact=True).click()
            expect(page.locator("#status")).to_have_text("No tested indicators found")
            expect(page.locator("#signal-count")).to_have_text("0")
            if os.environ.get("REFRESH_LEGACY_SCREENSHOTS") == "1":
                page.screenshot(path=str(ROOT/"evidence-routine.png"),full_page=True,animations="disabled")
            print("PASS routine demo → bounded no-indicators outcome")

            page.get_by_role("button",name="Review signals",exact=True).click()
            expect(page.locator("#status")).to_have_text("Review suggested")
            expect(findings).to_contain_text("visible_link_host_differs")
            page.get_by_role("button",name="Mailing-list lookalike",exact=True).click()
            expect(page.locator("#source")).to_contain_text("Mailing-list lookalike")
            expect(findings).to_contain_text("Unverified Received timeline: 1 of 1")
            expect(findings).to_contain_text("2026-12-10T12:00:00+00:00")
            expect(findings).to_contain_text("Mixed DMARC claims")
            expect(findings).to_contain_text("Mailing-list headers are present")
            expect(findings).not_to_contain_text("192[.]0[.]2[.]40")
            if os.environ.get("REFRESH_LEGACY_SCREENSHOTS") == "1":
                page.screenshot(path=str(ROOT/"evidence-list.png"),full_page=True,animations="disabled")
            page.get_by_role("checkbox",name="Include defanged relay IP hints in the report").check()
            page.get_by_role("button",name="Mailing-list lookalike",exact=True).click()
            expect(findings).to_contain_text("Unverified relay IP: 192[.]0[.]2[.]40")
            print("PASS mailing-list lookalike → conflicting claims in context; relay hints opt-in")
            page.get_by_role("button",name="Clear case").click()
            expect(page.locator("#headers")).to_have_value("")
            expect(page.locator("#relay-hints")).not_to_be_checked()
            page.get_by_role("button",name="Deep review",exact=True).click()
            expect(page.locator("#source")).to_contain_text("Deep review")
            expect(findings).to_contain_text("html_password_form")
            expect(findings).to_contain_text("visible_link_host_differs")
            expect(findings).to_contain_text("relative HTML links unresolved")
            expect(findings).not_to_contain_text("PRIVATE-FORM-FIXTURE")
            with page.expect_download() as deep_download:
                page.get_by_role("button",name="Export JSON",exact=True).click()
            deep_export = Path(deep_download.value.path()).read_text()
            assert json.loads(deep_export)["coverage"]["relative_html_links_not_resolved"] == 1
            assert "PRIVATE-FIXTURE" not in deep_export and "PRIVATE-FORM" not in deep_export
            expect(page.locator("#review")).to_contain_text("HTML password form")
            page.screenshot(path=str(ROOT/"evidence-deep-review.png"),full_page=True,animations="disabled")
            print("PASS deep review demo → HTML form and link evidence, explicit coverage, redacted JSON")
            page.set_viewport_size({"width":320,"height":740})
            page.get_by_role("button",name="Partial scan",exact=True).focus()
            page.keyboard.press("Enter")
            expect(page.locator("#status")).to_contain_text("Review incomplete")
            expect(page.locator("#review")).to_contain_text("Unsupported MIME")
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.screenshot(path=str(ROOT/"evidence-mobile.png"),full_page=True,animations="disabled")
            # An invalid replacement must drop all evidence from the previous case.
            page.get_by_role("button",name="Analyze file",exact=True).click()
            expect(page.get_by_role("status")).to_contain_text("Choose a non-empty file")
            expect(page.locator("#export")).to_be_disabled()
            expect(page.locator("#review")).to_be_empty()
            # Invalidate a pending request before its response can replace the new input.
            def change_input(route):
                page.locator("#headers").fill("From: replacement@example.test")
                route.continue_()
            page.route("**/demo/deep", change_input)
            with page.expect_response("**/demo/deep"):
                page.get_by_role("button",name="Deep review",exact=True).click()
            expect(page.locator("#review")).to_be_empty()
            expect(page.locator("#export")).to_be_disabled()
            page.get_by_role("button",name="Clear case").click()
            expect(page.get_by_role("button",name="Export JSON")).to_be_disabled()
            expect(page.get_by_role("button",name="Deep review",exact=True)).to_be_focused()
            page.unroute("**/demo/deep", change_input)
            for button, error in [("Analyze file", "Choose a non-empty file"),
                                  ("Analyze headers", "Paste a non-empty header block")]:
                def reject_replacement(route):
                    page.get_by_role("button", name=button, exact=True).click()
                    route.continue_()
                page.route("**/demo/deep", reject_replacement)
                with page.expect_response("**/demo/deep") as response:
                    page.get_by_role("button",name="Deep review",exact=True).click()
                assert response.value.json()["report"]["signals"]
                page.evaluate("new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
                expect(page.get_by_role("status")).to_contain_text(error)
                expect(page.locator("#review")).to_be_empty()
                expect(page.locator("#export")).to_be_disabled()
                page.unroute("**/demo/deep", reject_replacement)
            print("PASS pending demo cannot replace either invalid-input status or enable export")
            print("PASS 320 CSS px reflow, keyboard action, reset focus and stale-result protection")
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
