"""Optional real-browser regression checks against a loopback Vite server.

Run with: uv run --no-project --with playwright python frontend/tests/browser-regressions.py
API responses are fixtures: these checks exercise UI state, not backend authentication.
"""
import argparse
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

USER = {"id": "fixture-account", "email": "fixture@example.invalid",
        "display_name": "Fixture Person", "role": "shopkeeper"}
TOKEN = "A" * 43


class Fixture:
    def __init__(self, scenario):
        self.scenario = scenario
        self.user = None if scenario == "retry" else dict(USER)
        if scenario == "invite":
            self.user["role"] = "customer"
        self.session_requests = 0
        self.hold_session = False
        self.pending_session = []
        self.pending_preview = []

    def route(self, route):
        path = route.request.url.split("/api", 1)[-1]
        if path == "/auth/me":
            self.session_requests += 1
            if self.scenario == "retry":
                if self.hold_session:
                    self.pending_session.append(route)
                else:
                    route.abort("connectionrefused")
            else:
                route.fulfill(status=200 if self.user else 401,
                              json=self.user or {"detail": "authentication required"})
        elif path == "/auth/login":
            self.user = dict(USER)
            route.fulfill(json=self.user)
        elif path == "/auth/logout":
            self.user = None
            route.fulfill(status=401, json={"detail": "authentication required"})
        elif path == "/connection-invitations/preview":
            self.pending_preview.append(route)
        elif path == "/security":
            route.fulfill(json={"devices": [], "certificates": []})
        elif path == "/shops" and self.scenario == "logout":
            route.fulfill(status=401, json={"detail": "authentication required"})
        elif path in ("/shops", "/connections", "/ledgers", "/transactions"):
            route.fulfill(json=[])
        else:
            route.fulfill(status=404, json={"detail": "Fixture route unavailable"})


def run(args):
    failures = []
    checks = []
    output = Path(args.output) if args.output else None
    if output:
        output.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        options = {"executable_path": args.browser} if args.browser else {}
        browser = playwright.chromium.launch(**options)
        for scenario in ("invite", "logout", "retry"):
            fixture = Fixture(scenario)
            context = browser.new_context(viewport={"width": 390, "height": 844},
                                          reduced_motion="reduce")
            page = context.new_page()
            page.set_default_timeout(10000)
            page.on("pageerror", lambda error: failures.append(str(error)))
            page.route("**/api/**", fixture.route)
            if scenario == "invite":
                with page.expect_request("**/connection-invitations/preview"):
                    page.goto(f"{args.url}/#connect={TOKEN}")
                panel = page.locator(".invite-preview-panel")
                expect(panel.get_by_role("status")).to_be_visible()
                page.evaluate("location.hash = '#connect=bad'")
                expect(panel.get_by_role("button", name="Retry", exact=True)).to_be_enabled()
                expect(panel.get_by_role("status")).to_have_count(0)
                assert fixture.pending_preview, "Preview was not actually pending"
                fixture.pending_preview.pop().fulfill(json={
                    "shop": {"id": "shop", "name": "Old shop"},
                    "owner": {"display_name": "Old owner"},
                    "expires_at": 1900000000, "status": "available",
                })
                page.wait_for_load_state("networkidle")
                expect(panel.get_by_role("button", name="Retry", exact=True)).to_be_enabled()
                expect(page.get_by_role("button", name="Confirm connection", exact=True)).to_have_count(0)
                checks.append("Invalid invite clears pending state and ignores old preview")
            else:
                page.goto(args.url)
                if scenario == "logout":
                    expect(page.locator(".welcome-row")).to_be_visible()
                    expect(page.locator(".error-toast")).to_contain_text("authentication required")
                    page.get_by_role("button", name="Open navigation", exact=True).click()
                    page.get_by_role("button", name="Sign out", exact=True).click()
                    expect(page.get_by_role("heading", name="Sign in", exact=True)).to_be_visible()
                    expect(page.locator(".profile")).to_have_count(0)
                    expect(page.locator(".error-toast")).to_have_count(0)
                    checks.append("Expired server session can sign out locally")
                else:
                    retry = page.get_by_role("button", name="Retry connection", exact=True)
                    expect(retry).to_be_visible()
                    fixture.hold_session = True
                    with page.expect_request("**/api/auth/me"):
                        retry.click()
                    page.locator('input[name="email"]').fill(USER["email"])
                    page.locator('input[name="password"]').fill("fixture-password-long")
                    page.get_by_role("button", name="Continue", exact=True).click()
                    expect(page.locator(".welcome-row")).to_be_visible()
                    assert fixture.pending_session, "Session retry was not actually pending"
                    fixture.pending_session.pop().fulfill(
                        status=401, json={"detail": "authentication required"})
                    page.wait_for_load_state("networkidle")
                    expect(page.locator(".welcome-row")).to_be_visible()
                    expect(page.get_by_role("heading", name="Sign in", exact=True)).to_have_count(0)
                    checks.append("Late session retry cannot undo successful sign-in")
            if output:
                page.screenshot(path=str(output / f"{scenario}.png"), full_page=True)
            context.close()
        browser.close()
    assert not failures, failures
    report = {"checks": checks, "page_errors": failures,
              "scope": "Real browser UI with mocked API responses"}
    if output:
        (output / "report.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(report))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:5174")
    parser.add_argument("--browser", help="Optional Chromium executable path")
    parser.add_argument("--output", help="Optional evidence directory")
    run(parser.parse_args())
