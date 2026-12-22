"""Ambil tangkapan layar dashboard baru pada tiga status selama serangan nyata."""
import subprocess
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

BASE = Path(__file__).resolve().parent.parent
OUT = BASE / "docs" / "screenshots"
OUT.mkdir(parents=True, exist_ok=True)


def hero_cls(page):
    return page.get_attribute("#hero", "class")


with sync_playwright() as pw:
    browser = pw.chromium.launch()
    page = browser.new_page(viewport={"width": 1280, "height": 1000})
    page.goto("http://127.0.0.1:5000/")
    page.wait_for_timeout(1500)
    assert "AMAN" in hero_cls(page), hero_cls(page)
    page.screenshot(path=str(OUT / "dashboard-aman.png"))
    print("AMAN captured")

    sim = subprocess.Popen(
        [sys.executable, "simulator/simulasi_ransom.py", "--delay", "0.8"],
        cwd=BASE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )

    seen = set()
    deadline = time.time() + 40
    while time.time() < deadline:
        cls = hero_cls(page) or ""
        if "SERANGAN" in cls and "serangan" not in seen:
            page.screenshot(path=str(OUT / "dashboard-serangan.png"))
            seen.add("serangan")
            print("SERANGAN captured")
        if "TERPULIHKAN" in cls and "terpulihkan" not in seen:
            page.wait_for_timeout(1500)
            page.screenshot(path=str(OUT / "dashboard-terpulihkan.png"))
            seen.add("terpulihkan")
            print("TERPULIHKAN captured")
            break
        page.wait_for_timeout(80)

    print("simulator exit:", sim.wait(timeout=10))
    browser.close()
print("done:", sorted(p.name for p in OUT.glob("*.png")))
