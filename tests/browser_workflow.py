"""Real Chromium workflow against an explicitly running synthetic local app.

Creates fresh fictional accounts; never resets a database or attacks another host.
Run using a Python environment containing playwright after installing Chromium.
"""
import json
import hashlib
import os
import re
import time
import ssl
import subprocess
import tempfile
import uuid
from pathlib import Path
from urllib.parse import urlparse

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
BASE = os.environ.get("KHATA_TEST_URL", "http://127.0.0.1:5173")
if urlparse(BASE).hostname not in {"localhost", "127.0.0.1", "::1"}:
    raise SystemExit("This demonstration permits loopback targets only.")
PASSWORD = "Fictional-browser-account-927!"
VAULT = "Fictional-browser-vault-927!"
OUTPUT = ROOT / "docs/evidence"
SCREENSHOTS = OUTPUT / "screenshots"
SCREENSHOTS.mkdir(parents=True, exist_ok=True)
observations = []


def recorded(name, start):
    observations.append({"name": name, "pass": True,
                         "duration_seconds": round(time.perf_counter() - start, 3)})


def nav(page, name):
    page.locator("nav").get_by_role("button", name=re.compile(f"^{name}")).click()


def register(page, role, email, name):
    start = time.perf_counter()
    page.goto(BASE)
    page.get_by_role("button", name="Create account", exact=True).click()
    page.get_by_label("Your name", exact=True).fill(name)
    page.locator('select[name="role"]').select_option(role)
    page.get_by_label("Email address", exact=True).fill(email)
    page.get_by_label("Password", exact=True).fill(PASSWORD)
    page.get_by_role("button", name="Continue", exact=True).click()
    expect(page.locator(".profile")).to_contain_text(name)
    recorded(f"Register fictional {role}", start)


def enroll(page):
    start = time.perf_counter()
    nav(page, "Preferences")
    page.get_by_role("button", name="Fetch & check published root", exact=True).click()
    public_root = Path(os.environ.get("KHATA_TEST_TRUST_ROOT", str(ROOT / "state/ca/root.pem")))
    digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(public_root.read_text())).hexdigest()
    fingerprint = ":".join(digest[i:i + 2] for i in range(0, len(digest), 2)).upper()
    expect(page.locator(".fingerprint code")).to_have_text(fingerprint)
    page.get_by_label("Key-store passphrase", exact=True).fill(VAULT)
    page.get_by_role("button", name="Create device keys", exact=True).click()
    expect(page.locator(".inline-status")).to_contain_text(
        "enrollment completed", timeout=30000
    )
    stored = page.evaluate("""async () => {
      const user=await (await fetch('/api/auth/me')).json();
      const directory=await fetch('/api/directory/'+user.id);
      return {status:directory.status,hasPrivateLocalStorage:
        Object.keys(localStorage).some(k=>/private|password|session/i.test(k))};
    }""")
    assert stored == {"status": 200, "hasPrivateLocalStorage": False}, stored
    recorded("Browser key generation and two-key possession enrollment", start)


def send_entry(shop, kind, amount, description):
    shop.reload()
    nav(shop, "Overview")
    shop.get_by_role("button", name="New entry", exact=False).click()
    modal = shop.get_by_role("dialog")
    modal.get_by_label(re.compile("^Entry type")).select_option(kind)
    modal.get_by_label("Amount (NPR)", exact=True).fill(amount)
    modal.get_by_label("What is this for?", exact=True).fill(description)
    with shop.expect_response(
        lambda response: response.url.endswith("/api/transactions")
        and response.request.method == "POST"
    ) as response_info:
        modal.get_by_role("button", name="Encrypt & send", exact=True).click()
    response = response_info.value
    assert response.status == 201, response.text()
    expect(modal).not_to_be_visible()
    return response.json()["id"]


def review(customer, tid, approve=True):
    customer.reload()
    nav(customer, "Requests")
    card = customer.locator(".request-card").filter(has_text=tid[:8])
    card.get_by_role("button", name="Review entry").click()
    modal = customer.get_by_role("dialog")
    expect(modal).to_contain_text("Signature verified", timeout=20000)
    route = "approve" if approve else "reject"
    with customer.expect_response(
        lambda response: response.url.endswith(f"/api/transactions/{tid}/{route}")
    ) as response_info:
        modal.get_by_role(
            "button", name="Approve entry" if approve else "Decline", exact=True
        ).click()
    response = response_info.value
    assert response.status == 200, response.text()
    expect(modal).not_to_be_visible()
    return response.json()


def verified_balance(page, expected):
    page.reload()
    nav(page, "My ledgers")
    page.get_by_role("button", name="Unlock & verify balances").click()
    expect(page.locator(".balance-row strong")).to_have_text(
        re.compile(rf"{re.escape(expected)}"), timeout=20000
    )
    assert not page.get_by_role("alert").count(), page.locator("body").inner_text()


def main():
    errors = []
    confirmations = []
    launch = {"headless": True}
    if os.environ.get("KHATA_CHROMIUM"):
        launch["executable_path"] = os.environ["KHATA_CHROMIUM"]
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(**launch)
        shop_context = browser.new_context(viewport={"width": 1440, "height": 1000})
        customer_context = browser.new_context(viewport={"width": 1440, "height": 1000})
        shop, customer = shop_context.new_page(), customer_context.new_page()
        for page in (shop, customer):
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.on("dialog", lambda dialog: (
                dialog.accept(VAULT) if dialog.type == "prompt"
                else (confirmations.append(dialog.message), dialog.accept())
            ))
        suffix = uuid.uuid4().hex[:10]
        customer_email = f"browser-customer-{suffix}@example.test"
        register(shop, "shopkeeper", f"browser-shop-{suffix}@example.test", "Fictional Shopkeeper")
        register(customer, "customer", customer_email, "Fictional Customer")
        enroll(shop)
        enroll(customer)
        start = time.perf_counter()
        nav(shop, "Connections")
        shop.get_by_label("Shop name", exact=True).fill("Fictional Grocery")
        shop.get_by_role("button", name="Add a shop", exact=True).click()
        expect(shop.locator('select[name="shop_id"] option')).to_have_text("Fictional Grocery")
        shop.get_by_label("Customer email", exact=True).fill(customer_email)
        shop.get_by_role("button", name="Ask to connect", exact=True).click()
        expect(shop.locator(".listrow")).to_contain_text("pending")
        customer.reload()
        nav(customer, "Connections")
        customer.get_by_role("button", name="Accept", exact=True).click()
        expect(customer.locator(".listrow")).to_contain_text("accepted")
        recorded("Explicit customer-shop connection acceptance", start)
        start = time.perf_counter()
        tid = send_entry(shop, "credit", "1250.50", "Fictional groceries")
        receipt = review(customer, tid)
        assert any("1250.50" in text.replace(",", "") and "Fictional groceries" in text
                   for text in confirmations)
        verified_balance(customer, "1,250.50")
        verified_balance(shop, "1,250.50")
        recorded("Encrypted credit, explicit approval, two client-verified balances", start)
        start = time.perf_counter()
        tid = send_entry(shop, "credit", "100.00", "Fictional declined entry")
        review(customer, tid, approve=False)
        verified_balance(customer, "1,250.50")
        recorded("Customer rejection does not change verified balance", start)
        start = time.perf_counter()
        tid = send_entry(shop, "repayment", "250.50", "Fictional partial repayment")
        repayment = review(customer, tid)
        verified_balance(customer, "1,000.00")
        verified_balance(shop, "1,000.00")
        recorded("Partial repayment and independently recomputed balances", start)
        # Idempotency observed through the same credentialed browser session.
        result = customer.evaluate("""async receipt => {
          const csrf=document.cookie.split('; ').find(v=>v.startsWith('khata_csrf=')).split('=')[1];
          const r=await fetch('/api/transactions/'+receipt.envelope.id+'/approve',{
            method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},
            body:JSON.stringify({signature:receipt.signatures.customer})});
          const ledgers=await (await fetch('/api/ledgers')).json();
          const ledger=await (await fetch('/api/ledgers/'+ledgers[0].id)).json();
          return {status:r.status,sequence:ledger.sequence,records:ledger.records.length};
        }""", repayment)
        assert result == {"status": 200, "sequence": 2, "records": 2}, result
        observations.append({"name": "Repeated approved submission appends no duplicate record",
                             "pass": True, "observed": result})
        shop.screenshot(path=str(SCREENSHOTS / "verified-ledger-desktop.png"), full_page=True)
        customer.set_viewport_size({"width": 390, "height": 844})
        expect(customer.locator(".sidebar")).not_to_be_in_viewport()
        customer.get_by_role("button", name="Open navigation", exact=True).click()
        expect(customer.locator(".sidebar")).to_be_in_viewport(ratio=0.9)
        nav(customer, "My ledgers")
        expect(customer.locator(".sidebar")).not_to_be_in_viewport()
        customer.screenshot(path=str(SCREENSHOTS / "verified-ledger-mobile.png"), full_page=True)
        assert customer.evaluate("document.documentElement.scrollWidth <= innerWidth")
        customer.set_viewport_size({"width": 1440, "height": 1000})
        start = time.perf_counter()
        nav(customer, "Preferences")
        customer.get_by_role("button", name="Light", exact=True).click()
        expect(customer.locator("html")).to_have_attribute("data-theme", "light")
        customer.get_by_role("button", name="Dark", exact=True).click()
        expect(customer.locator("html")).to_have_attribute("data-theme", "dark")
        customer.screenshot(path=str(SCREENSHOTS / "appearance-dark.png"), full_page=True)
        customer.reload()
        expect(customer.locator("html")).to_have_attribute("data-theme", "dark")
        nav(customer, "Preferences")
        customer.get_by_role("button", name="System", exact=True).click()
        customer.emulate_media(color_scheme="light")
        expect(customer.locator("html")).to_have_attribute("data-theme", "light")
        customer.emulate_media(color_scheme="dark")
        expect(customer.locator("html")).to_have_attribute("data-theme", "dark")
        customer.get_by_role("button", name="नेपाली", exact=True).click()
        expect(customer.locator("html")).to_have_attribute("lang", "ne")
        customer.reload()
        expect(customer.locator("html")).to_have_attribute("lang", "ne")
        customer.get_by_role("button", name="Change language", exact=True).click()
        expect(customer.locator("html")).to_have_attribute("lang", "en")
        customer.reload()
        expect(customer.locator("html")).to_have_attribute("lang", "en")
        recorded("Light/Dark/System, live OS response and language preference persistence", start)
        start = time.perf_counter()
        trust = customer.evaluate("async()=>await (await fetch('/api/trust')).json()")
        with tempfile.TemporaryDirectory(prefix="khata-browser-receipt-") as temporary:
            directory = Path(temporary)
            root = Path(os.environ.get("KHATA_TEST_TRUST_ROOT", str(ROOT / "state/ca/root.pem")))
            directory.joinpath("issuer.pem").write_text(trust["issuing_certificate"])
            directory.joinpath("crl.pem").write_text(trust["crl"])
            receipt_path = directory / "receipt.json"
            receipt_path.write_text(json.dumps(repayment))
            command = [
                str(ROOT / ".venv/bin/python"), str(ROOT / "verifier/verify_receipt.py"),
                str(receipt_path), "--root", str(root),
                "--issuer", str(directory / "issuer.pem"),
                "--crl", str(directory / "crl.pem"),
            ]
            valid = subprocess.run(command, capture_output=True, text=True, check=False)
            assert valid.returncode == 0, valid.stderr
            altered = json.loads(json.dumps(repayment))
            ciphertext = altered["envelope"]["ciphertext"]
            altered["envelope"]["ciphertext"] = ("A" if ciphertext[0] != "A" else "B") + ciphertext[1:]
            receipt_path.write_text(json.dumps(altered))
            invalid = subprocess.run(command, capture_output=True, text=True, check=False)
            assert invalid.returncode == 1, invalid.stdout
        recorded("Database-independent Python verification; changed ciphertext rejected", start)
        # The public browser verifier processes local bytes, not an uploaded financial file.
        start = time.perf_counter()
        nav(customer, "My ledgers")
        with customer.expect_download() as downloaded:
            customer.get_by_role("button", name="Download", exact=True).last.click()
        assert downloaded.value.suggested_filename.endswith(".json")
        customer.get_by_role("button", name="Sign out", exact=True).click()
        customer.get_by_role("button", name="Verify a receipt on this device", exact=True).click()
        customer.get_by_label("Receipt file").set_input_files({
            "name": "synthetic-receipt.json", "mimeType": "application/json",
            "buffer": json.dumps(repayment).encode(),
        })
        expect(customer.locator(".verified-receipt")).to_contain_text(
            "Signatures and record hash verified", timeout=20000
        )
        customer.get_by_label("Receipt file").set_input_files({
            "name": "altered-synthetic-receipt.json", "mimeType": "application/json",
            "buffer": json.dumps(altered).encode(),
        })
        expect(customer.get_by_role("alert")).to_be_visible()
        expect(customer.locator(".verified-receipt")).not_to_be_visible()
        recorded("Real receipt download and private local browser verification", start)
        assert not errors, errors
        OUTPUT.joinpath("browser.json").write_text(
            json.dumps({"tests": observations, "javascript_errors": errors,
                        "limitations": ["Not an exhaustive WCAG or browser compatibility audit.",
                                        "Theme/language persistence verified separately."]}, indent=2)
        )
        print(json.dumps({"passed": len(observations), "javascript_errors": errors}, indent=2))
        # Keep public receipt output out of logs; independent verification is a separate step.
        assert receipt["record_hash"] != repayment["record_hash"]
        browser.close()


if __name__ == "__main__":
    main()
