"""Optional smoke test: pip install playwright; playwright install chromium."""
import functools
import http.server
import json
import os
from pathlib import Path
import threading

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *_):
        pass


def assert_fits(page):
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), page.viewport_size
    assert page.get_by_role("heading", level=1).is_visible()


def main():
    handler = functools.partial(QuietHandler, directory=str(ROOT / "dashboard"))
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}/"
        with sync_playwright() as driver:
            browser = driver.chromium.launch(executable_path=os.getenv("CHROMIUM_EXECUTABLE"))
            for width in (320, 390, 768, 1024, 1440):
                page = browser.new_page(viewport={"width": width, "height": 780},
                                        is_mobile=width <= 390, has_touch=width <= 390)
                errors = []
                external = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.on("request", lambda req: external.append(req.url) if not req.url.startswith(url) else None)
                page.goto(url)
                assert page.locator("#project").inner_text() == "RiskBeacon Demo"
                assert_fits(page)
                page.locator("#showAll").click()
                assert_fits(page)
                page.locator("#kind").select_option("needs_review")
                assert page.locator("#allResults article").count() == 1
                page.locator("#search").fill("no match")
                assert page.locator("#allResults article").count() == 0
                page.locator("#search").fill("demo")
                page.locator("#allResults button").click()
                assert page.get_by_role("dialog").is_visible()
                assert page.locator("#detailFacts").inner_text().find("src/demo.py") >= 0
                assert_fits(page)
                page.keyboard.press("Escape")
                assert not page.get_by_role("dialog").is_visible()
                assert page.locator("#allResults button").evaluate("(el) => el === document.activeElement")
                page.locator("[data-view=coverage]").click()
                assert_fits(page)
                assert "ما انْفحص" in page.locator("#sources").inner_text()

                data = {"schema_version":1, "project":"<b>Local demo</b>", "comparison_enabled":True,
                        "coverage":{"advisories":"OSV","dependency_count":19,"static_sarif":True,
                                    "live_endpoints_checked":False},
                        "host_evidence":{"source":"linux_ss","internet_reachability":"not_verified","policy_provided":True,
                            "listeners":[{"protocol":"tcp","port":443,"scope":"wildcard","policy_status":"review"}]},
                        "findings":[{"kind":"needs_review","status":"new","rule":f"REVIEW-{i}",
                                     "source":"Demo", "path":"src/"+"x"*380+".py","line":12}
                                    for i in range(19)]}
                page.locator("#file").set_input_files({"name":"local.json", "mimeType":"application/json",
                                                      "buffer":json.dumps(data).encode()})
                page.wait_for_function("document.querySelector('#project').textContent === '<b>Local demo</b>'")
                assert page.locator("#project b").count() == 0
                assert "TCP 443" in page.locator("#hostPorts").inner_text()
                assert "غير مدرج" in page.locator("#hostPorts").inner_text()
                assert_fits(page)
                page.locator("[data-view=findings]").click()
                assert_fits(page)
                assert page.locator("#allResults article").count() == 16
                page.locator("#nextPage").click()
                assert page.locator("#allResults article").count() == 3
                page.locator("#allResults button").first.click()
                assert_fits(page)
                page.locator("#closeDetails").click()
                page.locator("#file").set_input_files({"name":"bad.json", "mimeType":"application/json",
                                                      "buffer":b"{}"})
                page.locator("#message.error").wait_for()
                assert page.locator("#project").inner_text() == "<b>Local demo</b>"
                page.locator("[data-view=coverage]").click()
                page.locator("#resetDemo").click()
                assert page.locator("#project").inner_text() == "RiskBeacon Demo"
                assert not errors, errors
                assert not external, external
                page.close()
                print(f"PASS: {width}px | 3 views, filtering, details, pagination and local import")
            browser.close()
        server.shutdown()


if __name__ == "__main__":
    main()
