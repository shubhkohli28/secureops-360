"""Render only the three synthetic dashboards on the ephemeral CI stack."""
from pathlib import Path
import os
from playwright.sync_api import sync_playwright, expect

if os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
    raise SystemExit("Disposable runner only")
target = Path(__file__).resolve().parents[1] / "results" / "dashboards"
target.mkdir(parents=True, exist_ok=True)
origin = "https://127.0.0.1:15601"
user, password = os.environ.pop("LAB_AUTH").split(":", 1)
with sync_playwright() as playwright:
    browser = playwright.chromium.launch(channel="chrome")
    # This container uses its own short-lived CA issued for a Compose hostname.
    context = browser.new_context(ignore_https_errors=True, viewport={"width": 1600, "height": 1100})
    context.route("**/*", lambda route: route.continue_() if route.request.url.startswith(origin + "/")
                  else route.abort())
    login = context.request.post(origin + "/auth/login", data={"username": user, "password": password},
                                 headers={"osd-xsrf": "true"}, max_redirects=0)
    if login.status not in (200, 302):
        raise SystemExit(f"Local dashboard login failed with status {login.status}")
    page = context.new_page()
    for slug, title, evidence in [
        ("identity", "Account creation", "WS-14"),
        ("endpoint", "Process starts", "report.exe"),
        ("integrity", "Modified", "policy.txt"),
    ]:
        page.goto(origin + "/app/dashboards#/view/secureops-" + slug, wait_until="domcontentloaded")
        try:
            expect(page.get_by_text(title, exact=True).first).to_be_visible(timeout=60000)
            expect(page.get_by_text(evidence, exact=False).first).to_be_visible(timeout=45000)
            expect(page.locator('[data-test-subj="embeddableError"]')).to_have_count(0)
        except AssertionError:
            print(page.locator("body").inner_text()[:1000])
            raise
        page.screenshot(path=target / (slug + ".png"), full_page=True)
        print("Rendered", slug, "with matching evidence.")
    browser.close()
