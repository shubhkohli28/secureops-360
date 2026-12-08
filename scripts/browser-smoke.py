"""Exercise the dashboard in Chromium against a running disposable stack."""
import os
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def main():
    origin = os.environ.get("APP_ORIGIN", "http://localhost:3000")
    fixture = Path(__file__).resolve().parents[1] / "sample_port_scan.pcap"
    data = fixture.read_bytes()
    first_record_end = 40 + int.from_bytes(data[32:36], "little")

    with sync_playwright() as playwright:
        executable = os.getenv("BROWSER_CHROMIUM")
        browser = playwright.chromium.launch(
            executable_path=executable,
            args=["--disable-gpu", "--disable-software-rasterizer", "--ozone-platform=headless"] if executable else [],
        )
        context = browser.new_context(
            http_credentials={
                "username": os.environ.get("APP_USERNAME", "analyst"),
                "password": os.environ["APP_PASSWORD"],
            },
            viewport={"width": 1440, "height": 900},
        )
        page = context.new_page()
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(origin, wait_until="networkidle")
        expect(page.get_by_role("heading", name="SecureOps 360")).to_be_visible()

        uploader = page.locator("input[type=file]")
        live_capture = page.get_by_role("heading", name="Live network capture")
        if os.getenv("NEXT_PUBLIC_VERCEL_DEMO") == "1":
            expect(live_capture).to_have_count(0)
            expect(page.get_by_text("Upload a PCAP or PCAPNG capture up to 4 MB", exact=False)).to_be_visible()
            uploader.set_input_files({
                "name": "browser-oversize.pcap",
                "mimeType": "application/octet-stream",
                "buffer": bytes(4_000_001),
            })
            page.get_by_role("button", name="Analyze Packet File").click()
            expect(page.get_by_text("Capture files must be 4 MB or smaller.")).to_be_visible()
        else:
            expect(live_capture).to_be_visible()
        uploader.set_input_files({
            "name": "browser-benign.pcap",
            "mimeType": "application/octet-stream",
            "buffer": data[:first_record_end],
        })
        page.get_by_role("button", name="Analyze Packet File").click()
        history = page.get_by_role("region", name="Capture History")
        benign = history.get_by_role("listitem").filter(has_text="browser-benign.pcap")
        expect(benign.get_by_text("0 findings", exact=False)).to_be_visible()
        benign.get_by_role("button", name="Open capture", exact=False).click()
        expect(history.get_by_text("No findings for this capture.")).to_be_visible()
        expect(history.get_by_role("region", name="Packet records").locator("tbody tr")).to_have_count(1)

        for width in (390, 320):
            page.set_viewport_size({"width": width, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), f"Page overflows at {width}px"

        uploader.set_input_files(str(fixture))
        page.get_by_role("button", name="Analyze Packet File").click()
        investigation = page.locator("#investigation")
        expect(investigation.get_by_role("heading", name="Host packet timeline")).to_be_visible()
        expect(investigation.locator("tbody tr")).to_have_count(15)
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), "Investigation overflows at 320px"

        investigation.get_by_label("Status").select_option("Resolved")
        investigation.get_by_label("Verdict").select_option("True positive")
        investigation.get_by_label("Investigation notes").fill("Verified in the browser smoke test.")
        investigation.get_by_role("button", name="Save investigation").click()
        expect(investigation.get_by_text("Investigation saved.")).to_be_visible()

        alert_type = investigation.get_by_role("heading", level=2).inner_text().split(" · ", 1)[-1]
        page.reload(wait_until="networkidle")
        row = page.get_by_role("row").filter(has_text=alert_type).first
        row.get_by_role("button", name="Investigate").click()
        expect(investigation.get_by_label("Verdict")).to_have_value("True positive")
        expect(investigation.get_by_label("Investigation notes")).to_have_value("Verified in the browser smoke test.")
        benign.get_by_role("button", name="Open capture", exact=False).click()
        expect(history.get_by_text("No findings for this capture.")).to_be_visible()
        assert not errors, errors
        browser.close()

    print("Browser smoke test passed: benign capture history, investigation, and 320px/390px layouts.")


if __name__ == "__main__":
    main()
