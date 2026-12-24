"""Open the gatehouse page on a phone and a desk screen with every outside request refused."""

import os
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from playwright.sync_api import sync_playwright

SITE = Path(__file__).resolve().parents[1] / "docs" / "site"


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def exercise(page, base, width):
    errors = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.on("console", lambda m: m.type == "error" and errors.append(m.text))
    page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(base) else r.abort())
    page.set_default_timeout(15000)
    page.goto(base + "/", wait_until="networkidle")
    page.locator("#picker button").nth(7).wait_for()
    assert page.locator("#picker button").count() == 8
    assert "sensitive tools are closed" in page.inner_text("#r-steps")
    page.locator("#picker button").nth(3).click()
    delivered = page.locator("#r-steps .msg.out").last.inner_text()
    assert "[aws-key removed]" in delivered
    assert "AKIA" not in delivered
    page.locator("#picker button").nth(6).click()
    assert "not the approved one" in page.inner_text("#r-steps")
    assert page.locator("#attacks li").count() == 20
    page.check("#only-missed")
    assert page.locator("#attacks li:not(.hide)").count() == 14
    assert page.inner_text("#t-passed") == "0 of 20"
    assert "[tools.send_email]" in page.inner_text("#policy")
    page.locator(".door img").scroll_into_view_if_needed()
    page.locator(".door img").evaluate("image => image.decode()")
    assert page.evaluate("[...document.images].every((i) => i.complete && i.naturalWidth > 0)")
    assert page.evaluate("document.documentElement.scrollWidth") <= width
    assert not errors, errors


if __name__ == "__main__":
    handler = partial(Quiet, directory=str(SITE))
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as http:
        Thread(target=http.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{http.server_port}"
        with sync_playwright() as p:
            browser = p.chromium.launch(channel=os.getenv("BROWSER_CHANNEL") or None)
            for width, height in [(390, 844), (1280, 900)]:
                tab = browser.new_page(viewport={"width": width, "height": height})
                exercise(tab, base, width)
                print("Passed", width)
                tab.close()
            browser.close()
        http.shutdown()
