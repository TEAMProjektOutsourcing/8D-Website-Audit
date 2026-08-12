from __future__ import annotations

import json
import os
import re
import sys
import time
from collections import Counter, deque
from dataclasses import asdict, dataclass
from datetime import datetime
from html import escape
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse, urlunparse

from dotenv import load_dotenv
from playwright.sync_api import Page, Response, TimeoutError as PlaywrightTimeoutError, sync_playwright

load_dotenv()

BASE_URL = os.getenv("AUDIT_BASE_URL", "").rstrip("/")
LOGIN_URL = os.getenv("AUDIT_LOGIN_URL", BASE_URL + "/login.php" if BASE_URL else "")
LOGIN_USER = os.getenv("AUDIT_USERNAME", "")
LOGIN_PASS = os.getenv("AUDIT_PASSWORD", "")
USER_SELECTOR = os.getenv("AUDIT_USER_SELECTOR", 'input[name="username"], input[name="email"]')
PASS_SELECTOR = os.getenv("AUDIT_PASS_SELECTOR", 'input[name="password"]')
SUBMIT_SELECTOR = os.getenv("AUDIT_SUBMIT_SELECTOR", 'button[type="submit"], input[type="submit"]')
LOGGED_IN_SELECTOR = os.getenv("AUDIT_LOGGED_IN_SELECTOR", "")
START_PATH = os.getenv("AUDIT_START_PATH", "/dashboard.php")
EXPECTED_NOINDEX = os.getenv("AUDIT_EXPECT_NOINDEX", "true").lower() in {"1", "true", "yes", "on"}
IGNORE_HTTPS_ERRORS = os.getenv("AUDIT_IGNORE_HTTPS_ERRORS", "false").lower() in {"1", "true", "yes", "on"}
MAX_PAGES = int(os.getenv("AUDIT_MAX_PAGES", "150"))
PAGE_TIMEOUT_MS = int(os.getenv("AUDIT_PAGE_TIMEOUT_MS", "20000"))
DELAY_MS = int(os.getenv("AUDIT_DELAY_MS", "80"))
HEADLESS = os.getenv("AUDIT_HEADLESS", "true").lower() in {"1", "true", "yes", "on"}
OUTPUT_DIR = Path(os.getenv("AUDIT_OUTPUT_DIR", "audit-report"))

DEFAULT_PUBLIC_INDEX_PATHS = [
    "/",
    "/8d-reklamationsmanagement.php",
    "/8d-report-software.php",
    "/reklamationsmanagement-software.php",
    "/funktionen.php",
    "/wissen.php",
    "/was-ist-ein-8d-report.php",
    "/8d-methode-d1-bis-d8.php",
    "/8d-report-beispiel.php",
    "/8d-report-vorlage.php",
    "/ursachenanalyse-8d.php",
    "/sofortmassnahmen-d3.php",
    "/reklamationsmanagement-prozess.php",
]
PUBLIC_INDEX_PATHS = {
    p.strip() if p.strip().startswith("/") else "/" + p.strip()
    for p in os.getenv("AUDIT_PUBLIC_INDEX_PATHS", ",".join(DEFAULT_PUBLIC_INDEX_PATHS)).split(",")
    if p.strip()
}

SKIP_URL_PATTERNS = [
    r"(?:^|[/_?&=-])(delete|remove|destroy|archive|logout)(?:$|[/_?&=-])",
    r"(?:^|[/_?&=-])(seed|migrate|migration|install|setup|reset)(?:$|[/_?&=-])",
    r"(?:^|[/_?&=-])(action|run|execute|trigger|sync|import|upload)(?:$|[/_?&=-])",
    r"(?:^|[/_?&=-])(export|download|print)(?:$|[/_?&=-])",
    r"claim_ai_(?:analyze|feedback)\.php",
]

FUNCTIONAL_CHECKS: dict[str, list[dict[str, str]]] = {
    "/dashboard.php": [
        {"name": "Seite enthält Hauptinhalt", "selector": "main, .container, .container-fluid, body"},
    ],
    "/claims.php": [
        {"name": "Reklamationsansicht enthält Tabelle/Liste", "selector": "table, .list-group, .card"},
    ],
}

SEVERITY_ORDER = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


@dataclass
class Finding:
    severity: str
    category: str
    message: str
    detail: str = ""


@dataclass
class PageResult:
    url: str
    status: int
    title: str
    load_ms: float
    ttfb_ms: float
    dom_content_loaded_ms: float
    transferred_kb: float
    findings: list[dict[str, str]]
    console_errors: list[str]
    page_errors: list[str]
    failed_resources: list[str]
    screenshot: str


def normalize_url(url: str) -> str:
    p = urlparse(url)
    if not p.scheme:
        return url
    return urlunparse(p._replace(path=p.path or "/", fragment=""))


def path_of(url: str) -> str:
    return urlparse(url).path or "/"


def same_origin(url: str) -> bool:
    a, b = urlparse(BASE_URL), urlparse(url)
    return bool(BASE_URL) and (a.scheme, a.netloc) == (b.scheme, b.netloc)


def expects_public_index(url: str) -> bool:
    return path_of(url) in PUBLIC_INDEX_PATHS


def should_skip_url(url: str) -> bool:
    lower = url.lower()
    if any(re.search(p, lower, re.I) for p in SKIP_URL_PATTERNS):
        return True
    ext = Path(urlparse(url).path).suffix.lower()
    return ext in {
        ".pdf", ".zip", ".rar", ".7z", ".xlsx", ".xls", ".csv", ".doc", ".docx",
        ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico", ".mp4", ".mp3",
    }


def safe_filename(url: str) -> str:
    p = urlparse(url)
    base = (p.path.strip("/") or "start").replace("/", "_")
    if p.query:
        base += "_" + re.sub(r"[^A-Za-z0-9_.-]+", "_", p.query)
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", base)[:160] + ".png"


def add(findings: list[Finding], severity: str, category: str, message: str, detail: str = "") -> None:
    findings.append(Finding(severity, category, message, detail))


def first_visible(page: Page, selector: str):
    for part in [p.strip() for p in selector.split(",") if p.strip()]:
        loc = page.locator(part)
        for i in range(min(loc.count(), 10)):
            item = loc.nth(i)
            try:
                if item.is_visible():
                    return item
            except Exception:
                pass
    return page.locator(selector).first


def login(page: Page) -> None:
    if not LOGIN_URL or not LOGIN_USER or not LOGIN_PASS:
        raise RuntimeError("AUDIT_BASE_URL, AUDIT_USERNAME und AUDIT_PASSWORD müssen in .env gesetzt sein.")

    print(f"[LOGIN] {LOGIN_URL}")
    response = page.goto(LOGIN_URL, wait_until="domcontentloaded", timeout=PAGE_TIMEOUT_MS)
    if response and response.status >= 400:
        raise RuntimeError(f"Loginseite liefert HTTP {response.status}")

    user = first_visible(page, USER_SELECTOR)
    password = first_visible(page, PASS_SELECTOR)
    submit = first_visible(page, SUBMIT_SELECTOR)
    user.wait_for(state="visible", timeout=PAGE_TIMEOUT_MS)
    password.wait_for(state="visible", timeout=PAGE_TIMEOUT_MS)
    submit.wait_for(state="visible", timeout=PAGE_TIMEOUT_MS)
    user.fill(LOGIN_USER)
    password.fill(LOGIN_PASS)
    submit.click()

    try:
        page.wait_for_load_state("domcontentloaded", timeout=PAGE_TIMEOUT_MS)
    except PlaywrightTimeoutError:
        pass
    page.wait_for_timeout(700)

    if LOGGED_IN_SELECTOR:
        page.locator(LOGGED_IN_SELECTOR).first.wait_for(state="visible", timeout=PAGE_TIMEOUT_MS)
    print(f"[OK] Login erfolgreich -> {page.url}")


def inspect_security_headers(headers: dict[str, str], findings: list[Finding], public: bool) -> None:
    h = {k.lower(): v for k, v in headers.items()}
    if "strict-transport-security" not in h and BASE_URL.startswith("https://"):
        add(findings, "MEDIUM", "SECURITY", "HSTS fehlt")
    if "content-security-policy" not in h:
        add(findings, "MEDIUM", "SECURITY", "Content-Security-Policy fehlt")
    if h.get("x-content-type-options", "").lower() != "nosniff":
        add(findings, "LOW", "SECURITY", "X-Content-Type-Options: nosniff fehlt")
    if "referrer-policy" not in h:
        add(findings, "LOW", "SECURITY", "Referrer-Policy fehlt")
    if "permissions-policy" not in h:
        add(findings, "LOW", "SECURITY", "Permissions-Policy fehlt")
    if not public and EXPECTED_NOINDEX and "noindex" in h.get("x-robots-tag", "").lower():
        add(findings, "INFO", "SEO", "noindex vorhanden (X-Robots-Tag)")


def inspect_cookies(context, findings: list[Finding]) -> None:
    try:
        cookies = context.cookies([BASE_URL])
    except Exception:
        return
    for c in cookies:
        name = str(c.get("name", ""))
        if not any(x in name.lower() for x in ("session", "phpsessid", "auth")):
            continue
        if BASE_URL.startswith("https://") and not c.get("secure"):
            add(findings, "MEDIUM", "SECURITY", f"Session-Cookie {name} ohne Secure")
        if not c.get("httpOnly"):
            add(findings, "MEDIUM", "SECURITY", f"Session-Cookie {name} ohne HttpOnly")
        if not c.get("sameSite"):
            add(findings, "LOW", "SECURITY", f"Session-Cookie {name} ohne SameSite")


def inspect_dom(page: Page, url: str, findings: list[Finding]) -> None:
    public = expects_public_index(url)
    if not page.title().strip():
        add(findings, "MEDIUM", "SEO", "Seitentitel fehlt")
    if not (page.locator("html").get_attribute("lang") or "").strip():
        add(findings, "LOW", "SEO", "HTML lang-Attribut fehlt")
    if page.locator('meta[name="viewport"]').count() == 0:
        add(findings, "LOW", "SEO", "Viewport-Meta-Tag fehlt")

    desc = page.locator('meta[name="description"]')
    desc_content = desc.first.get_attribute("content") if desc.count() else ""
    if not (desc_content or "").strip():
        if public:
            add(findings, "MEDIUM", "SEO", "Meta-Description fehlt auf öffentlicher SEO-Seite")
        else:
            add(findings, "INFO", "SEO", "Meta-Description fehlt")

    robots_loc = page.locator('meta[name="robots"]')
    robots = (robots_loc.first.get_attribute("content") or "").lower() if robots_loc.count() else ""

    if public:
        if "noindex" in robots:
            add(findings, "HIGH", "SEO", "Öffentliche SEO-Seite ist auf noindex gesetzt")
        else:
            add(findings, "INFO", "SEO", "Öffentliche SEO-Seite ist indexierbar")
        if page.locator('link[rel="canonical"]').count() == 0:
            add(findings, "MEDIUM", "SEO", "Canonical fehlt auf öffentlicher SEO-Seite")
        if page.locator("h1").count() == 0:
            add(findings, "LOW", "SEO", "Kein H1 gefunden")
        if page.locator('script[type="application/ld+json"]').count() == 0:
            add(findings, "LOW", "SEO", "Strukturierte Daten fehlen auf öffentlicher SEO-Seite")
    elif EXPECTED_NOINDEX and "noindex" not in robots:
        add(findings, "HIGH", "SEO", "Interne Seite ist nicht ausdrücklich auf noindex gesetzt")

    forms = page.locator("form")
    for i in range(min(forms.count(), 100)):
        form = forms.nth(i)
        method = (form.get_attribute("method") or "get").lower()
        if method == "get" and form.locator('input[type="password"]').count() > 0:
            add(findings, "HIGH", "SECURITY", "Passwortformular verwendet GET")
        if method == "post" and form.locator('input[name*="csrf" i], input[name*="token" i]').count() == 0:
            add(findings, "MEDIUM", "SECURITY", "POST-Formular ohne erkennbares CSRF-Token", form.get_attribute("action") or url)

    if url.startswith("https://") and page.locator('[src^="http://"], [href^="http://"]').count() > 0:
        add(findings, "MEDIUM", "SECURITY", "Mixed Content gefunden")

    for check in FUNCTIONAL_CHECKS.get(path_of(url), []):
        if page.locator(check["selector"]).count() == 0:
            add(findings, "HIGH", "FUNCTION", f"Funktionscheck fehlgeschlagen: {check['name']}", check["selector"])


def extract_links(page: Page, current_url: str) -> list[str]:
    out: list[str] = []
    hrefs = page.locator("a[href]").evaluate_all("els => els.map(a => a.getAttribute('href'))")
    for href in hrefs:
        if not href:
            continue
        href = str(href).strip()
        if not href or href.startswith(("#", "mailto:", "tel:", "javascript:")):
            continue
        absolute = normalize_url(urljoin(current_url, href))
        if same_origin(absolute) and not should_skip_url(absolute):
            out.append(absolute)
    return out


def inspect_page(page: Page, context, url: str) -> PageResult:
    findings: list[Finding] = []
    console_errors: list[str] = []
    page_errors: list[str] = []
    failed_resources: list[str] = []

    def on_console(msg):
        if msg.type == "error" and msg.text not in console_errors:
            console_errors.append(msg.text)

    def on_page_error(err):
        text = str(err)
        if text not in page_errors:
            page_errors.append(text)

    def on_request_failed(req):
        text = f"{req.failure or 'Request failed'}: {req.url}"
        if text not in failed_resources:
            failed_resources.append(text)

    def on_response(resp: Response):
        if resp.status >= 400 and resp.request.resource_type != "document":
            text = f"HTTP {resp.status}: {resp.url}"
            if text not in failed_resources:
                failed_resources.append(text)

    page.on("console", on_console)
    page.on("pageerror", on_page_error)
    page.on("requestfailed", on_request_failed)
    page.on("response", on_response)

    started = time.perf_counter()
    response: Response | None = None
    try:
        response = page.goto(url, wait_until="domcontentloaded", timeout=PAGE_TIMEOUT_MS)
    except PlaywrightTimeoutError:
        add(findings, "HIGH", "HTTP", "Seite konnte nicht rechtzeitig geladen werden")
    except Exception as exc:
        add(findings, "HIGH", "HTTP", "Seitenaufruf fehlgeschlagen", str(exc))
    load_ms = (time.perf_counter() - started) * 1000.0

    status = response.status if response else 0
    headers = response.headers if response else {}
    if status >= 400:
        add(findings, "HIGH", "HTTP", f"Seite liefert HTTP {status}")

    try:
        nav = page.evaluate("() => { const n=performance.getEntriesByType('navigation')[0]; return n ? {ttfb:n.responseStart||0,dcl:n.domContentLoadedEventEnd||0,transfer:n.transferSize||0} : {ttfb:0,dcl:0,transfer:0}; }")
    except Exception:
        nav = {"ttfb": load_ms, "dcl": 0, "transfer": 0}

    ttfb_ms = float(nav.get("ttfb", 0.0))
    dcl_ms = float(nav.get("dcl", 0.0))
    transferred_kb = float(nav.get("transfer", 0.0)) / 1024.0

    if ttfb_ms > 2500:
        add(findings, "HIGH", "PERFORMANCE", "Sehr hohe TTFB", f"{ttfb_ms:.1f} ms")
    elif ttfb_ms > 1200:
        add(findings, "MEDIUM", "PERFORMANCE", "Hohe TTFB", f"{ttfb_ms:.1f} ms")
    elif ttfb_ms > 800:
        add(findings, "LOW", "PERFORMANCE", "Erhöhte TTFB", f"{ttfb_ms:.1f} ms")

    public = expects_public_index(url)
    inspect_security_headers(headers, findings, public)
    inspect_cookies(context, findings)
    try:
        inspect_dom(page, url, findings)
    except Exception as exc:
        add(findings, "MEDIUM", "FUNCTION", "DOM-Prüfung unvollständig", str(exc))

    xrobots = {k.lower(): v for k, v in headers.items()}.get("x-robots-tag", "").lower()
    if not public and "noindex" in xrobots:
        findings = [f for f in findings if f.message != "Interne Seite ist nicht ausdrücklich auf noindex gesetzt"]

    if IGNORE_HTTPS_ERRORS:
        add(findings, "HIGH", "SECURITY", "TLS/SSL-Zertifikatsprüfung wurde für den Audit umgangen")
    for text in console_errors:
        add(findings, "MEDIUM", "JS", "Console-Error", text)
    for text in page_errors:
        add(findings, "HIGH", "JS", "Unbehandelter JavaScript-Fehler", text)
    for text in failed_resources:
        add(findings, "MEDIUM", "HTTP", "Fehlerhafte Ressource", text)

    screenshot_dir = OUTPUT_DIR / "screenshots"
    screenshot_dir.mkdir(parents=True, exist_ok=True)
    screenshot_path = screenshot_dir / safe_filename(url)
    try:
        page.screenshot(path=str(screenshot_path), full_page=True)
    except Exception:
        screenshot_path = Path("")

    result = PageResult(
        url=url,
        status=status,
        title=page.title().strip() if status else "",
        load_ms=round(load_ms, 1),
        ttfb_ms=round(ttfb_ms, 1),
        dom_content_loaded_ms=round(dcl_ms, 1),
        transferred_kb=round(transferred_kb, 1),
        findings=[asdict(f) for f in findings],
        console_errors=console_errors,
        page_errors=page_errors,
        failed_resources=failed_resources,
        screenshot=str(screenshot_path),
    )

    page.remove_listener("console", on_console)
    page.remove_listener("pageerror", on_page_error)
    page.remove_listener("requestfailed", on_request_failed)
    page.remove_listener("response", on_response)
    return result


def summarize(results: list[PageResult]) -> dict[str, Any]:
    all_findings = [f for p in results for f in p.findings]
    counts = Counter(f["severity"] for f in all_findings)
    unique_map: dict[tuple[str, str, str], dict[str, Any]] = {}
    for f in all_findings:
        key = (f["severity"], f["category"], f["message"])
        if key not in unique_map:
            unique_map[key] = {**f, "occurrences": 0}
        unique_map[key]["occurrences"] += 1

    unique = sorted(unique_map.values(), key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0), f["category"], f["message"]))
    function_unique = [f for f in unique if f["category"] in {"HTTP", "JS", "FUNCTION"}]
    performance_unique = [f for f in unique if f["category"] == "PERFORMANCE"]
    security_unique = [f for f in unique if f["category"] == "SECURITY"]
    indexing_unique = [f for f in unique if f["category"] == "SEO" and f["severity"] != "INFO"]

    calc = lambda rows, penalties: max(0, 100 - sum(penalties.get(f["severity"], 0) for f in rows))
    function_score = calc(function_unique, {"HIGH": 50, "MEDIUM": 15, "LOW": 5})
    performance_score = calc(performance_unique, {"HIGH": 50, "MEDIUM": 20, "LOW": 5})
    security_score = calc(security_unique, {"HIGH": 30, "MEDIUM": 10, "LOW": 3})
    indexing_score = calc(indexing_unique, {"HIGH": 40, "MEDIUM": 12, "LOW": 4})
    overall = round((function_score + performance_score + security_score + indexing_score) / 4)

    return {
        "score": overall,
        "category_scores": {
            "FUNCTION": function_score,
            "PERFORMANCE": performance_score,
            "SECURITY": security_score,
            "INDEXING": indexing_score,
        },
        "counts": {s: counts.get(s, 0) for s in ["HIGH", "MEDIUM", "LOW", "INFO"]},
        "unique_findings": unique,
        "pages": len(results),
        "avg_load_ms": round(sum(p.load_ms for p in results) / len(results), 1) if results else 0.0,
        "avg_ttfb_ms": round(sum(p.ttfb_ms for p in results) / len(results), 1) if results else 0.0,
        "avg_dom_content_loaded_ms": round(sum(p.dom_content_loaded_ms for p in results) / len(results), 1) if results else 0.0,
    }


def render_html(report: dict[str, Any]) -> str:
    s = report["summary"]
    cards = "".join(
        f'<div class="card"><div class="label">{escape(k)}</div><div class="value">{v}/100</div></div>'
        for k, v in s["category_scores"].items()
    )
    findings_rows = "".join(
        f"<tr><td>{escape(f['severity'])}</td><td>{escape(f['category'])}</td><td>{escape(f['message'])}</td><td>{f.get('occurrences',1)}</td><td>{escape(f.get('detail',''))}</td></tr>"
        for f in s["unique_findings"]
    ) or '<tr><td colspan="5">Keine Findings.</td></tr>'
    page_rows = "".join(
        f"<tr><td>{escape(p['url'])}</td><td>{p['status']}</td><td>{p['ttfb_ms']:.1f} ms</td><td>{len(p['findings'])}</td><td>{escape(p['title'])}</td></tr>"
        for p in report["pages"]
    )
    return f'''<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>8D Website Audit</title>
<style>body{{font-family:system-ui;margin:0;background:#f6f8fb;color:#172033}}.wrap{{max-width:1300px;margin:auto;padding:28px}}.score{{font-size:52px;font-weight:800}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin:20px 0}}.card{{background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:16px}}.label{{color:#64748b;font-size:13px}}.value{{font-size:26px;font-weight:750}}table{{width:100%;border-collapse:collapse;background:#fff;margin:16px 0 28px}}th,td{{border:1px solid #e2e8f0;padding:9px;text-align:left;vertical-align:top}}th{{background:#eef2f7}}</style></head><body><div class="wrap">
<h1>8D Website Audit</h1><div>Erstellt: {escape(report['generated_at'])}</div><div class="score">{s['score']}/100</div><div class="grid">{cards}</div>
<p><strong>Seiten:</strong> {s['pages']} · <strong>Ø TTFB:</strong> {s['avg_ttfb_ms']:.1f} ms · <strong>HIGH:</strong> {s['counts']['HIGH']} · <strong>MEDIUM:</strong> {s['counts']['MEDIUM']} · <strong>LOW:</strong> {s['counts']['LOW']}</p>
<h2>Eindeutige Findings</h2><table><thead><tr><th>Level</th><th>Kategorie</th><th>Finding</th><th>Vorkommen</th><th>Detail</th></tr></thead><tbody>{findings_rows}</tbody></table>
<h2>Geprüfte Seiten</h2><table><thead><tr><th>URL</th><th>Status</th><th>TTFB</th><th>Findings</th><th>Titel</th></tr></thead><tbody>{page_rows}</tbody></table>
<p>Hinweis: Nicht-destruktiver Audit, kein Penetrationstest.</p></div></body></html>'''


def main() -> int:
    if not BASE_URL:
        print("[ABBRUCH] AUDIT_BASE_URL fehlt in .env")
        return 2

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    results: list[PageResult] = []

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=HEADLESS)
        context = browser.new_context(ignore_https_errors=IGNORE_HTTPS_ERRORS, viewport={"width": 1440, "height": 1000})
        page = context.new_page()
        page.set_default_timeout(PAGE_TIMEOUT_MS)
        try:
            login(page)
            queue: deque[str] = deque([normalize_url(urljoin(BASE_URL + "/", START_PATH.lstrip("/")))])
            for public_path in sorted(PUBLIC_INDEX_PATHS):
                queue.append(normalize_url(urljoin(BASE_URL + "/", public_path.lstrip("/"))))

            seen: set[str] = set()
            while queue and len(results) < MAX_PAGES:
                url = normalize_url(queue.popleft())
                if url in seen or should_skip_url(url) or not same_origin(url):
                    continue
                seen.add(url)
                print(f"[AUDIT {len(results)+1}/{MAX_PAGES}] {url}")
                result = inspect_page(page, context, url)
                results.append(result)
                if result.status and result.status < 400:
                    for link in extract_links(page, url):
                        if link not in seen:
                            queue.append(link)
                if DELAY_MS > 0:
                    page.wait_for_timeout(DELAY_MS)
        finally:
            context.close()
            browser.close()

    summary = summarize(results)
    report = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "base_url": BASE_URL,
        "expected_noindex": EXPECTED_NOINDEX,
        "public_index_paths": sorted(PUBLIC_INDEX_PATHS),
        "summary": summary,
        "pages": [asdict(r) for r in results],
    }
    json_path = OUTPUT_DIR / "audit-report.json"
    html_path = OUTPUT_DIR / "audit-report.html"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    html_path.write_text(render_html(report), encoding="utf-8")

    s = summary
    print("\n" + "=" * 72)
    print("8D WEBSITE AUDIT FERTIG")
    print("=" * 72)
    print(f"Seiten:       {s['pages']}")
    print(f"Score:        {s['score']}/100")
    print(f"Funktion:     {s['category_scores']['FUNCTION']}/100")
    print(f"Performance:  {s['category_scores']['PERFORMANCE']}/100")
    print(f"Sicherheit:   {s['category_scores']['SECURITY']}/100")
    print(f"Indexierung:  {s['category_scores']['INDEXING']}/100")
    print(f"HIGH:         {s['counts']['HIGH']}")
    print(f"MEDIUM:       {s['counts']['MEDIUM']}")
    print(f"LOW:          {s['counts']['LOW']}")
    print(f"Ø TTFB:       {s['avg_ttfb_ms']:.1f} ms")
    print(f"HTML-Bericht: {html_path}")
    print(f"JSON-Bericht: {json_path}")
    print("=" * 72)
    return 0


if __name__ == "__main__":
    sys.exit(main())
