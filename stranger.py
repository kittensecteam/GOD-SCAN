#!/usr/bin/env python3
"""
STRANGER
THIS TOOL IS BUILD BY THE STRANGER FROM KITTENSECTEAM.

A local web app for:
  - SCAN APK          : find exposed secrets (Firebase, API keys, tokens...) in an APK
  - SCAN WEBSITE      : find hardcoded credentials, detect tech stack, gather site
                         info, and discover admin panels (Quick or Deep mode)
  - FIREBASE CHECK    : read-only check for public Firebase RTDB rules across common paths

This tool only reads information that is already public (what a browser
or `unzip` would already see, or a path a browser could be pointed at
directly). It does not download, edit or store another project's data.
The Firebase check only reports whether rules are SECURE or VULNERABLE,
it never writes data. Admin-panel discovery only sends plain GET requests
to common paths - the same thing a browser does when you type an address -
it does not try to log in, bypass anything, or hide itself from the
target. There is no "stealth" or "anonymous" mode: an authorized security
test does not need to hide from the system it is testing.
"""

import sys
import subprocess
import importlib
import re
import os
import io
import time
import uuid
import threading
import zipfile
import traceback
import webbrowser
import socket
import shutil
import ipaddress
import concurrent.futures
from urllib.parse import urljoin, urlparse

# ---------------------------------------------------------------------------
# Auto-install dependencies
# ---------------------------------------------------------------------------
REQUIRED = ["flask", "requests", "certifi"]


def ensure_packages():
    missing = []
    for pkg in REQUIRED:
        try:
            importlib.import_module(pkg)
        except ImportError:
            missing.append(pkg)
    if not missing:
        return
    print(f"\033[1;32m[+] Installing required packages: {', '.join(missing)}\033[0m")
    try:
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "--quiet", *missing],
            check=True,
        )
    except subprocess.CalledProcessError:
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "--quiet",
             "--break-system-packages", *missing],
            check=True,
        )
    print("\033[1;32m[+] All packages installed\033[0m\n")


ensure_packages()


def ensure_system_packages():
    """
    Auto-installs Termux (`pkg`) packages this tool needs, the same way
    ensure_packages() does for pip packages. Safe to call on non-Termux
    systems: if `pkg` isn't available, it's skipped silently.
    """
    checks = [("ip", "iproute2"), ("nmap", "nmap")]
    missing_pkgs = sorted({pkgname for binary, pkgname in checks if shutil.which(binary) is None})
    if not missing_pkgs:
        return
    print(f"\033[1;32m[+] Installing system packages: {', '.join(missing_pkgs)}\033[0m")
    try:
        subprocess.run(["pkg", "install", "-y", *missing_pkgs],
                        check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print("\033[1;32m[+] System packages installed\033[0m\n")
    except FileNotFoundError:
        pass  # not running under Termux - nothing to do


ensure_system_packages()

from flask import Flask, request, jsonify, Response  # noqa: E402
import requests  # noqa: E402
import certifi  # noqa: E402

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 300 * 1024 * 1024  # 300 MB upload limit

CA_BUNDLE = certifi.where()
HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

R = "\033[1;31m"
G = "\033[1;32m"
B = "\033[1;34m"
C = "\033[1;36m"
N = "\033[0m"

BANNER = r"""
 ____ _____ ____      _    _   _  ____ _____ ____
/ ___|_   _|  _ \    / \  | \ | |/ ___| ____|  _ \
\___ \ | | | |_) |  / _ \ |  \| | |  _|  _| | |_) |
 ___) || | |  _ <  / ___ \| |\  | |_| | |___|  _ <
|____/ |_| |_| \_\/_/   \_\_| \_|\____|_____|_| \_\
"""


def log(msg, color=G):
    print(f"{color}{msg}{N}")


def http_get(url, timeout=10, allow_redirects=True):
    return requests.get(url, timeout=timeout, headers=HEADERS, verify=CA_BUNDLE,
                         allow_redirects=allow_redirects)


# ---------------------------------------------------------------------------
# Secret patterns (static detection only - no exploitation) + severity
# ---------------------------------------------------------------------------
PATTERNS = {
    "Private Key Block":       re.compile(rb"-----BEGIN (?:RSA |EC |)PRIVATE KEY-----"),
    "Database Connection URL": re.compile(rb"(?:mongodb(?:\+srv)?|mysql|postgres(?:ql)?)://[^\s\"'<>]{6,}"),
    "AWS Access Key":          re.compile(rb"AKIA[0-9A-Z]{16}"),
    "Stripe Secret Key":       re.compile(rb"sk_live_[0-9a-zA-Z]{20,}"),
    "Google API Key":          re.compile(rb"AIza[0-9A-Za-z\-_]{35}"),
    "GitHub Token":            re.compile(rb"gh[pousr]_[A-Za-z0-9]{36,}"),
    "Slack Token":             re.compile(rb"xox[baprs]-[0-9A-Za-z\-]{10,48}"),
    "Mailgun API Key":         re.compile(rb"key-[0-9a-zA-Z]{32}"),
    "SendGrid API Key":        re.compile(rb"SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}"),
    "Firebase Realtime DB":    re.compile(rb"https?://[a-zA-Z0-9\-]+\.firebaseio\.com"),
    "Firebase DB (new)":       re.compile(rb"https?://[a-zA-Z0-9\-]+\.firebasedatabase\.app"),
    "Firebase Project ID":     re.compile(rb'"project_id"\s*:\s*"([a-zA-Z0-9\-]+)"'),
    "Firebase Storage Bucket": re.compile(rb"[a-zA-Z0-9\-]+\.appspot\.com"),
    "Twilio Account SID":      re.compile(rb"AC[a-f0-9]{32}"),
    "JWT Token":               re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    "Stripe Publishable Key":  re.compile(rb"pk_live_[0-9a-zA-Z]{20,}"),
}

SEVERITY = {
    "Private Key Block": 100, "Database Connection URL": 95, "AWS Access Key": 92,
    "Stripe Secret Key": 90, "Google API Key": 85, "GitHub Token": 85,
    "Slack Token": 80, "Mailgun API Key": 75, "SendGrid API Key": 75,
    "Firebase Realtime DB": 70, "Firebase DB (new)": 70, "Firebase Project ID": 60,
    "Firebase Storage Bucket": 55, "Twilio Account SID": 50, "JWT Token": 45,
    "Stripe Publishable Key": 20,
}


def scan_bytes(data: bytes, source_name: str):
    findings = []
    for label, pattern in PATTERNS.items():
        for m in pattern.finditer(data):
            try:
                value = m.group(0).decode("utf-8", errors="ignore").strip("\"'")
            except Exception:
                continue
            findings.append({"type": label, "value": value, "source": source_name})
    return findings


def dedupe_sorted_findings(findings):
    seen = set()
    out = []
    for f in findings:
        key = (f["type"], f["value"])
        if key not in seen:
            seen.add(key)
            out.append(f)
    out.sort(key=lambda f: -SEVERITY.get(f["type"], 50))
    return out


CODE_SEVERITY = {200: 3, 301: 2, 302: 2, 403: 1, 401: 1}


def sort_path_hits(hits):
    return sorted(hits, key=lambda h: -CODE_SEVERITY.get(h["status_code"], 0))


# ---------------------------------------------------------------------------
# Admin panel path wordlists
# ---------------------------------------------------------------------------
_ADMIN_WORDS = [
    "admin", "administrator", "admins", "administration", "adminpanel", "admin-panel",
    "admin_panel", "admincp", "admin-cp", "admin_cp", "admin1", "admin2", "admin3",
    "admin4", "admin5", "admin6", "admin7", "admin8", "admin9", "admin01", "admin02",
    "adminarea", "admin-area", "admin_area", "administer", "moderator", "mod", "mods",
    "superadmin", "super-admin", "super_admin", "useradmin", "user-admin", "siteadmin",
    "site-admin", "webadmin", "web-admin", "sysadmin", "sys-admin", "rootadmin",
    "masteradmin", "backend", "back-end", "back_end", "backoffice", "back-office",
    "controlpanel", "control-panel", "control_panel", "cp", "cpanel1", "panel",
    "panels", "dashboard", "dash", "console", "portal", "management", "manage",
    "manager", "staffpanel", "staff-panel", "staff", "employee", "employees",
    "internal", "office", "secure", "secured", "private", "restricted", "members",
    "member", "memberarea", "member-area", "useraccount", "useraccounts", "account",
    "accounts", "login", "logins", "signin", "sign-in", "log-in", "auth",
    "authenticate", "authentication", "session", "sessions", "cms", "cmsadmin",
    "cms-admin", "webmaster", "master", "config", "configuration", "configure",
    "setup", "install", "installer", "update", "updates", "maintenance", "system",
    "systemadmin", "root", "su", "superuser", "phpmyadmin", "pma", "pma2023",
    "pma2024", "pma2025", "myadmin", "adminer", "adminerphp", "mysql", "mysqladmin",
    "sql", "sqladmin", "db", "dbadmin", "database", "data-admin", "dataadmin",
    "api-admin", "apiadmin", "admincenter", "admin-center", "admin_center",
    "controlcenter", "control-center", "hq", "securearea", "secure-area",
    "loginadmin", "login-admin", "admin-login", "admin_login", "adminhome",
    "admin-home", "home-admin", "dashadmin", "dash-admin", "adminx", "xadmin",
    "admin-x", "adm", "cms_admin", "my-admin", "myadministration", "owner",
    "ownerpanel", "owner-panel", "customer-admin", "clientarea", "client-area",
    "clients", "client", "users", "user", "usercp", "user-cp", "staffcp",
    "staff-cp", "modcp", "mod-cp", "controlroom", "control-room", "bo",
    "bo-admin", "ac", "acp", "adminweb", "web_admin", "backadmin",
    "control", "controls", "manage-users", "manageuser", "siteowner",
    "site-owner", "siteconfig", "site-config", "superuserpanel",
]

_EXTENSIONS = ["", "/", ".php", ".html", ".htm", ".asp", ".aspx", ".jsp", ".do"]
_QUICK_EXTENSIONS = ["", "/"]

_PREFIXES = [
    "", "old/", "backup/", "new/", "test/", "dev/", "staging/", "api/",
]

_CMS_SPECIFIC_PATHS = [
    "wp-admin/", "wp-admin/index.php", "wp-login.php", "wp-content/", "wp-json/",
    "administrator/", "administrator/index.php", "user/login", "users/sign_in",
    "typo3/", "typo3/index.php", "umbraco/", "umbraco/login", "craft/admin",
    "craft/admin/login", "magento/admin", "admin/magento", "joomla/administrator",
    "concrete5/index.php/dashboard", "ghost/", "ghost/#/signin", "sitecore/admin",
    "sitecore/login", "orchard/admin", "episerver/cms", "kentico/cmsadmin",
    "pimcore/admin", "drupal/user/login", "node/add", "admin/config",
    "panel/login", "cpanel/", "whm/", "webmin/", "plesk/", "directadmin/",
    "vestacp/", "ispconfig/", "phppgadmin/", "roundcube/", "webmail/",
    "squirrelmail/", "zimbra/", "grafana/login", "kibana/app/kibana", "jenkins/",
    "jenkins/login", "gitlab/users/sign_in", "portainer/", "rancher/", "traefik/",
    "nagiosxi/", "zabbix/", "icinga/", "rundeck/", "sonarqube/", "nexus/",
    "artifactory/", "jira/login.jsp", "confluence/login.action",
    "bamboo/login.action", "crowd/console", "tomcat/manager/html",
    "manager/html", "solr/admin", "elasticsearch/_cat", "couchdb/_utils",
    "mongo-express/", "phpredisadmin/", "redis-commander/", "adminer.php",
    "pma/index.php", "mysql/admin", "setup.php", "install.php", "config.php",
    "wp-config.php", ".env", ".git/config", "server-status", "server-info",
    "phpinfo.php", "info.php", "test.php", "backup/", "backups/", "old/",
    "dev/", "staging/", "beta/", "swagger-ui.html", "api-docs", "actuator",
    "actuator/health", "debug", "trace", "_profiler",
]


def _build_admin_paths():
    paths = set()
    for prefix in _PREFIXES:
        for word in _ADMIN_WORDS:
            for ext in _EXTENSIONS:
                paths.add("/" + prefix + word + ext)
    for p in _CMS_SPECIFIC_PATHS:
        paths.add("/" + p.lstrip("/"))
    i = 1
    while len(paths) < 10000:
        paths.add(f"/admin-extra-{i}")
        i += 1
    return sorted(paths)


def _build_quick_paths():
    paths = set()
    for word in _ADMIN_WORDS:
        for ext in _QUICK_EXTENSIONS:
            paths.add("/" + word + ext)
    for p in _CMS_SPECIFIC_PATHS[:60]:
        paths.add("/" + p.lstrip("/"))
    return sorted(paths)


ADMIN_PATHS = _build_admin_paths()
QUICK_ADMIN_PATHS = _build_quick_paths()
log(f"[+] Loaded {len(ADMIN_PATHS)} paths (Deep Mode), {len(QUICK_ADMIN_PATHS)} paths (Quick Mode)", C)


def discover_admin_paths_async(root_url, on_progress, path_list, cancel_check=None,
                                max_workers=40, per_request_timeout=4,
                                overall_time_budget=900):
    """
    Sends a plain GET to common admin/login paths off the site's root and
    reports which ones responded in an 'interesting' way (exist, redirect,
    or require auth). This never attempts to log in or bypass anything -
    it is the same kind of request a browser makes when visiting a URL.
    Calls on_progress(checked_count, hit_or_None) after every path.
    """
    start = time.time()
    checked = 0

    def check(path):
        target = urljoin(root_url, path)
        try:
            r = http_get(target, timeout=per_request_timeout, allow_redirects=False)
            if r.status_code in (200, 301, 302, 401, 403):
                return {"path": path, "status_code": r.status_code, "url": target}
        except Exception:
            return None
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {ex.submit(check, p): p for p in path_list}
        try:
            for fut in concurrent.futures.as_completed(futures):
                checked += 1
                res = None
                try:
                    res = fut.result()
                except Exception:
                    pass
                on_progress(checked, res)
                if cancel_check and cancel_check():
                    log(f"    [admin-scan] stopped by user at {checked}/{len(path_list)}", B)
                    break
                if time.time() - start > overall_time_budget:
                    log(f"    [admin-scan] time budget reached, stopping "
                        f"at {checked}/{len(path_list)}", B)
                    break
        finally:
            ex.shutdown(wait=False, cancel_futures=True)
    return checked


# ---------------------------------------------------------------------------
# Site info extraction (apps linked, files, external sites, social, contact)
# ---------------------------------------------------------------------------
_SOCIAL_DOMAINS = [
    "facebook.com", "instagram.com", "twitter.com", "x.com", "linkedin.com",
    "youtube.com", "youtu.be", "github.com", "t.me", "telegram.me", "wa.me",
    "whatsapp.com", "tiktok.com", "pinterest.com", "discord.gg", "discord.com",
    "reddit.com", "snapchat.com", "threads.net",
]
_APP_STORE_RE = re.compile(
    rb'https?://(?:play\.google\.com/store/apps[^\s"\'<>]*'
    rb'|apps\.apple\.com[^\s"\'<>]*|itunes\.apple\.com[^\s"\'<>]*)'
)
_FILE_RE = re.compile(
    rb'href=["\']([^"\']+\.(?:pdf|zip|rar|7z|apk|exe|msi|dmg|docx?|xlsx?|pptx?'
    rb'|csv|mp4|mp3|mov|avi))["\']', re.IGNORECASE
)
_HREF_RE = re.compile(rb'href=["\'](https?://[^"\']+)["\']')
_EMAIL_RE = re.compile(rb"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_TEL_RE = re.compile(rb'href=["\']tel:([^"\']+)["\']')
_SOCIAL_RE = re.compile(
    ("https?://(?:www\\.)?(?:" + "|".join(re.escape(d) for d in _SOCIAL_DOMAINS) + ")[^\\s\"'<>]*").encode(),
    re.IGNORECASE
)


def extract_site_info(blob: bytes, base_url: str):
    site_domain = urlparse(base_url).netloc.lower().lstrip("www.")

    def dec(b):
        return b.decode("utf-8", errors="ignore")

    app_links = sorted({dec(m.group(0)) for m in _APP_STORE_RE.finditer(blob)})
    files = sorted({urljoin(base_url, dec(m.group(1))) for m in _FILE_RE.finditer(blob)})
    social_links = sorted({dec(m.group(0)) for m in _SOCIAL_RE.finditer(blob)})
    emails = sorted({dec(m.group(0)) for m in _EMAIL_RE.finditer(blob)})
    phones = sorted({dec(m.group(1)) for m in _TEL_RE.finditer(blob)})

    external = set()
    for m in _HREF_RE.finditer(blob):
        href = dec(m.group(1))
        netloc = urlparse(href).netloc.lower().lstrip("www.")
        if not netloc or netloc == site_domain:
            continue
        if any(sd in netloc for sd in _SOCIAL_DOMAINS):
            continue
        if href in files or "play.google.com" in netloc or "apple.com" in netloc:
            continue
        external.add(href)

    external_sorted = sorted(external)
    return {
        "app_links": app_links,
        "files": files,
        "social_links": social_links,
        "external_links": external_sorted[:50],
        "external_links_total": len(external_sorted),
        "emails": emails,
        "phones": phones,
    }


# ---------------------------------------------------------------------------
# Technology / stack detection (passive, from public headers + page content)
# ---------------------------------------------------------------------------
def detect_technologies(headers, blob: bytes, url: str):
    found = []
    seen = set()

    def add(category, name):
        if (category, name) not in seen:
            seen.add((category, name))
            found.append({"category": category, "name": name})

    h = {k.lower(): v for k, v in headers.items()}
    text = blob.decode("utf-8", "ignore")
    tl = text.lower()

    if h.get("server"):
        add("Server", h["server"])
    if h.get("x-powered-by"):
        add("Language/Framework", h["x-powered-by"])
    if "cf-ray" in h or "cloudflare" in h.get("server", "").lower():
        add("Security/CDN", "Cloudflare")
    if "x-sucuri-id" in h:
        add("Security/CDN", "Sucuri")
    if "x-akamai-transformed" in h or "akamaighost" in h.get("server", "").lower():
        add("Security/CDN", "Akamai")
    if "x-amz-cf-id" in h:
        add("Security/CDN", "Amazon CloudFront")

    sc = h.get("set-cookie", "").lower()
    if "phpsessid" in sc:
        add("Language", "PHP")
    if "jsessionid" in sc:
        add("Language", "Java (JSP/Servlet)")
    if "asp.net_sessionid" in sc:
        add("Framework", "ASP.NET")
    if "laravel_session" in sc:
        add("Framework", "Laravel (PHP)")
    if "wordpress_logged_in" in sc:
        add("CMS", "WordPress")

    if "wp-content" in tl or "wp-includes" in tl:
        add("CMS", "WordPress")
    if "drupal.settings" in tl or "/sites/default/files" in tl:
        add("CMS", "Drupal")
    if re.search(r'content="joomla', tl):
        add("CMS", "Joomla")
    if "cdn.shopify.com" in tl or "shopify.theme" in tl:
        add("E-commerce", "Shopify")
    if "window.__next_data__" in tl:
        add("JS Framework", "Next.js")
    if "ng-version" in tl:
        add("JS Framework", "Angular")
    if "data-reactroot" in tl or "react-dom" in tl:
        add("JS Framework", "React")
    if "__vue__" in tl or "vue.config" in tl:
        add("JS Framework", "Vue.js")
    if "g-recaptcha" in tl or "recaptcha/api.js" in tl:
        add("CAPTCHA", "Google reCAPTCHA")
    if "hcaptcha.com" in tl:
        add("CAPTCHA", "hCaptcha")
    if "cf-chl" in tl or "checking your browser" in tl:
        add("Security/CDN", "Cloudflare (challenge page)")
    if "gtag(" in tl or "googletagmanager.com/gtag" in tl:
        add("Analytics", "Google Analytics")
    if "gtm-" in text:
        add("Analytics", "Google Tag Manager")
    if "bootstrap.min.css" in tl or "bootstrap.min.js" in tl:
        add("CSS Framework", "Bootstrap")
    if "tailwind" in tl:
        add("CSS Framework", "Tailwind CSS")
    if "jquery" in tl:
        add("JS Library", "jQuery")

    return found


# ---------------------------------------------------------------------------
# Network Scanner: nearby WiFi (via Termux:API) + own-LAN device discovery
# ---------------------------------------------------------------------------
def _rssi_label(rssi):
    try:
        rssi = int(rssi)
    except (TypeError, ValueError):
        return "Unknown"
    if rssi >= -50:
        return "Excellent"
    if rssi >= -60:
        return "Good"
    if rssi >= -70:
        return "Fair"
    if rssi >= -80:
        return "Weak"
    return "Very Weak"


def scan_nearby_wifi():
    """
    Uses Termux:API's `termux-wifi-scaninfo`, which calls Android's own
    WifiManager - the same scan the phone's Wi-Fi settings screen uses.
    Requires the Termux:API package AND the separate Termux:API companion
    app (with Location permission granted, which Android requires for
    Wi-Fi scan results).
    """
    if shutil.which("termux-wifi-scaninfo") is None:
        log("[+] termux-wifi-scaninfo missing - installing termux-api package...", G)
        try:
            subprocess.run(["pkg", "install", "-y", "termux-api"], check=False,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except FileNotFoundError:
            pass

    try:
        out = subprocess.run(
            ["termux-wifi-scaninfo"], capture_output=True, timeout=15, text=True
        )
    except FileNotFoundError:
        return None, ("The termux-api package could not be installed automatically. "
                       "This feature ALSO needs the separate 'Termux:API' app (not "
                       "just the package) installed from F-Droid or Google Play, "
                       "with Location permission granted - that one part can't be "
                       "automated, it's an Android app install.")
    except subprocess.TimeoutExpired:
        return None, "Wi-Fi scan timed out."

    if out.returncode != 0 or not out.stdout.strip():
        return None, ("Could not get scan results. Make sure the Termux:API app is "
                       "installed and has Location permission granted, and that "
                       "Wi-Fi + Location are turned on.")
    try:
        import json
        data = json.loads(out.stdout)
    except Exception:
        return None, "Could not parse Wi-Fi scan output."

    networks = []
    for net in data:
        rssi = net.get("rssi")
        networks.append({
            "ssid": net.get("ssid") or "(hidden)",
            "bssid": net.get("bssid", ""),
            "rssi": rssi,
            "signal": _rssi_label(rssi),
            "frequency": net.get("frequency_mhz") or net.get("frequency"),
        })
    networks.sort(key=lambda n: (n["rssi"] if isinstance(n["rssi"], int) else -999), reverse=True)
    return networks, None


def _get_own_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        s.connect(("8.8.8.8", 80))  # no packet actually sent for UDP connect
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return None


def _detect_own_subnet(own_ip):
    """
    Finds the real subnet (e.g. /24, /23, /16) for our own IP via `ip addr`,
    instead of assuming /24 - some routers use a different mask. Falls back
    to /24 if the `ip` command isn't available or parsing fails.
    """
    try:
        out = subprocess.run(["ip", "-4", "-o", "addr", "show"],
                              capture_output=True, timeout=3, text=True)
        for line in out.stdout.splitlines():
            if own_ip in line:
                m = re.search(r"inet (\d+\.\d+\.\d+\.\d+/\d+)", line)
                if m:
                    return m.group(1)
    except Exception:
        pass
    return own_ip + "/24"


def _read_arp_table():
    mac_by_ip = {}
    try:
        with open("/proc/net/arp") as f:
            lines = f.readlines()[1:]
        for line in lines:
            parts = line.split()
            if len(parts) >= 4 and parts[3] != "00:00:00:00:00:00":
                mac_by_ip[parts[0]] = parts[3]
    except Exception:
        pass
    return mac_by_ip


def _ping_cmd(ip):
    # Termux's own installed `ping` package usually can't send raw ICMP
    # without root (Android only grants that to its own system binary),
    # so prefer Android's privileged system ping when it exists.
    for candidate in ("/system/bin/ping", "/system/bin/toybox"):
        if os.path.exists(candidate):
            if candidate.endswith("toybox"):
                return [candidate, "ping", "-c", "1", "-W", "1", ip]
            return [candidate, "-c", "1", "-W", "1", ip]
    return ["ping", "-c", "1", "-W", "1", ip]


_PROBE_PORTS = [80, 443, 8080, 62078, 5000, 9100, 554, 445]


def _tcp_alive(ip, timeout=0.3):
    for port in _PROBE_PORTS:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            reachable = s.connect_ex((ip, port)) == 0
            s.close()
            if reachable:
                return True
        except Exception:
            continue
    return False


def _parse_nmap_sn(output):
    devices = []
    current = None
    for line in output.splitlines():
        line = line.strip()
        m = re.match(r"Nmap scan report for (?:(\S+) \(([\d.]+)\)|([\d.]+))", line)
        if m:
            if current:
                devices.append(current)
            if m.group(3):
                ip, hostname = m.group(3), None
            else:
                hostname, ip = m.group(1), m.group(2)
            current = {"ip": ip, "hostname": hostname or "Unknown", "mac": "Unknown"}
            continue
        m2 = re.match(r"MAC Address:\s*([0-9A-Fa-f:]{17})(?:\s*\(([^)]+)\))?", line)
        if m2 and current:
            current["mac"] = m2.group(1) + (f" ({m2.group(2)})" if m2.group(2) else "")
    if current:
        devices.append(current)
    return devices


def _scan_own_network_builtin(own_ip, network, hosts):
    """Pure-Python fallback: Android system ping, then a TCP-probe fallback,
    then this device's own ARP cache for MAC addresses."""
    alive = set()
    ping_cmd_template = _ping_cmd("PLACEHOLDER")

    def check_host(ip):
        cmd = [ip if part == "PLACEHOLDER" else part for part in ping_cmd_template]
        try:
            r = subprocess.run(cmd, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=3)
            if r.returncode == 0:
                alive.add(ip)
                return
        except Exception:
            pass
        if _tcp_alive(ip):
            alive.add(ip)

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
        list(ex.map(check_host, hosts))

    arp = _read_arp_table()
    devices = []
    for ip in sorted(alive, key=lambda x: int(x.split(".")[-1])):
        hostname = None
        try:
            hostname = socket.gethostbyaddr(ip)[0]
        except Exception:
            pass
        devices.append({"ip": ip, "mac": arp.get(ip, "Unknown"), "hostname": hostname or "Unknown"})
    return devices


def scan_own_network():
    """
    Discovers devices on the user's own local network: gets our own IP,
    detects the real subnet via `ip addr`, then scans it with `nmap -sn -v`
    (a ping scan - no ports touched) when nmap is available, since it
    combines ARP, ICMP and a couple of TCP probes more reliably than a
    single method. If nmap isn't available or finds nothing, falls back
    to a built-in Python ping+TCP prober. This only touches the user's
    own LAN - nothing leaves it.
    """
    own_ip = _get_own_ip()
    if not own_ip:
        return None, "Could not determine your own IP address on this network."

    subnet = _detect_own_subnet(own_ip)
    network = ipaddress.ip_network(subnet, strict=False)
    hosts = [str(ip) for ip in network.hosts()]
    if len(hosts) > 1024:
        hosts = hosts[:1024]  # safety cap for unusually large detected ranges

    devices_raw = None
    method = None

    if shutil.which("nmap"):
        log(f"[+] Running: nmap -sn -v ({len(hosts)} host(s) on {network})")
        try:
            out = subprocess.run(
                ["nmap", "-sn", "-v", *hosts],
                capture_output=True, timeout=120, text=True,
            )
            for line in out.stdout.splitlines():
                log(f"    [nmap] {line}", C)
            devices_raw = _parse_nmap_sn(out.stdout)
            method = "nmap -sn -v"
        except subprocess.TimeoutExpired:
            log("[!] nmap timed out, falling back to built-in scan", B)
        except Exception as e:
            log(f"[!] nmap failed ({e}), falling back to built-in scan", B)

    if not devices_raw:
        log(f"[+] Checking {len(hosts)} addresses on {network} "
            f"(ping, with a port-based fallback) ...")
        devices_raw = _scan_own_network_builtin(own_ip, network, hosts)
        method = method or "built-in ping/TCP probe"

    devices = []
    for d in devices_raw:
        d["is_you"] = d["ip"] == own_ip
        devices.append(d)
    devices.sort(key=lambda d: tuple(int(p) for p in d["ip"].split(".")))

    log(f"[+] Found {len(devices)} device(s) on {network} (method: {method})")
    return {"subnet": str(network), "own_ip": own_ip, "devices": devices, "method": method}, None


# ---------------------------------------------------------------------------
# Website Port Scanner (pure Python sockets - runs in this Termux process)
# ---------------------------------------------------------------------------
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP",
    69: "TFTP", 80: "HTTP", 88: "Kerberos", 110: "POP3", 111: "RPCbind",
    123: "NTP", 135: "MSRPC", 137: "NetBIOS-NS", 139: "NetBIOS-SSN",
    143: "IMAP", 161: "SNMP", 194: "IRC", 389: "LDAP", 443: "HTTPS",
    445: "SMB", 465: "SMTPS", 514: "Syslog", 587: "SMTP (submission)",
    631: "IPP (printing)", 636: "LDAPS", 873: "rsync", 990: "FTPS",
    993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN",
    1433: "MSSQL", 1521: "Oracle DB", 1723: "PPTP", 2049: "NFS",
    2082: "cPanel", 2083: "cPanel (SSL)", 2086: "WHM", 2087: "WHM (SSL)",
    2095: "Webmail", 2096: "Webmail (SSL)", 2181: "Zookeeper",
    2222: "SSH (alt)", 2375: "Docker API", 2376: "Docker API (TLS)",
    3000: "Dev server / Grafana", 3128: "Squid proxy", 3268: "LDAP GC",
    3306: "MySQL", 3389: "RDP", 3690: "SVN", 4000: "Dev server",
    4369: "Erlang port mapper", 4443: "HTTPS (alt)", 5000: "Dev server",
    5060: "SIP", 5432: "PostgreSQL", 5601: "Kibana", 5672: "RabbitMQ",
    5900: "VNC", 5901: "VNC (alt)", 5984: "CouchDB", 6000: "X11",
    6379: "Redis", 6380: "Redis (TLS)", 6443: "Kubernetes API",
    6667: "IRC", 7000: "Cassandra", 7001: "WebLogic", 7077: "Spark",
    8000: "HTTP (alt)", 8008: "HTTP (alt)", 8080: "HTTP proxy / alt",
    8081: "HTTP (alt)", 8086: "InfluxDB", 8088: "HTTP (alt)",
    8161: "ActiveMQ", 8200: "Vault", 8443: "HTTPS (alt)",
    8500: "Consul", 8888: "HTTP (alt) / Jupyter", 8983: "Solr",
    9000: "PHP-FPM / Dev", 9042: "Cassandra (CQL)", 9090: "HTTP (alt) / Prometheus",
    9092: "Kafka", 9200: "Elasticsearch", 9300: "Elasticsearch (transport)",
    9418: "Git", 9999: "Dev server", 10000: "Webmin",
    11211: "Memcached", 15672: "RabbitMQ (mgmt)", 27017: "MongoDB",
    27018: "MongoDB (alt)", 27019: "MongoDB (config)", 28017: "MongoDB (web)",
    50000: "SAP", 50070: "Hadoop HDFS",
}


def _grab_banner(sock, port, host):
    try:
        sock.settimeout(1.2)
        if port in (22, 21, 25, 110, 143, 587):
            data = sock.recv(200)
            return data.decode("utf-8", "ignore").strip() or None
        if port in (80, 8080, 8000, 8008, 8081, 8088, 8888, 9090, 3000, 5000, 4000):
            req = f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode()
            sock.sendall(req)
            data = sock.recv(400)
            line = data.decode("utf-8", "ignore").split("\r\n")[0]
            return line.strip() or None
    except Exception:
        return None
    return None


def scan_ports(host, ports, timeout=1.2, max_workers=60):
    def check(port):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        banner = None
        try:
            result = s.connect_ex((host, port))
            if result == 0:
                banner = _grab_banner(s, port, host)
                status = "open"
            else:
                status = "closed"
        except socket.timeout:
            status = "filtered"
        except Exception:
            status = "filtered"
        finally:
            try:
                s.close()
            except Exception:
                pass
        return {
            "port": port, "status": status,
            "service": COMMON_PORTS.get(port, "unknown"), "banner": banner,
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        results = list(ex.map(check, ports))

    order = {"open": 0, "closed": 1, "filtered": 2}
    results.sort(key=lambda r: (order.get(r["status"], 3), r["port"]))
    return results


# ---------------------------------------------------------------------------
# Background website-scan jobs (for the live progress bar)
# ---------------------------------------------------------------------------
SCANS = {}
SCANS_LOCK = threading.Lock()
BATCH_SEMAPHORE = threading.Semaphore(2)  # cap concurrent full site scans


def fresh_scan_state(url, mode):
    path_list = QUICK_ADMIN_PATHS if mode == "quick" else ADMIN_PATHS
    return {
        "url": url, "mode": mode, "checked": 0, "total": len(path_list), "found": [],
        "done": False, "error": None, "cancel_requested": False, "cancelled": False,
        "status_code": None, "scanned_scripts": 0, "findings": [], "info": {},
        "technologies": [],
    }


def run_website_scan(scan_id, url, mode="deep"):
    s = SCANS[scan_id]
    try:
        log(f"[+] Scanning website ({mode} mode): {url}")
        resp = http_get(url)
        html = resp.content
        base = resp.url
        findings = scan_bytes(html, url)
        combined = bytearray(html)

        js_links = re.findall(rb'src=["\']([^"\']+\.js)["\']', html)
        checked_js = 0
        for link in js_links:
            if checked_js >= 15:
                break
            link_str = link.decode("utf-8", errors="ignore")
            js_url = urljoin(base, link_str)
            try:
                js_resp = http_get(js_url, timeout=8)
                findings.extend(scan_bytes(js_resp.content, js_url))
                combined.extend(b"\n")
                combined.extend(js_resp.content)
                checked_js += 1
            except Exception:
                continue

        findings = dedupe_sorted_findings(findings)
        info = extract_site_info(bytes(combined), base)
        technologies = detect_technologies(resp.headers, bytes(combined), base)

        if findings:
            log(f"[!] {len(findings)} potential secret(s) found on {url}", R)
            for item in findings:
                log(f"    - {item['type']}: {item['value']}  (in {item['source']})", R)
        else:
            log(f"[+] No exposed secrets found on {url}")

        with SCANS_LOCK:
            s["status_code"] = resp.status_code
            s["scanned_scripts"] = checked_js
            s["findings"] = findings
            s["info"] = info
            s["technologies"] = technologies

        parsed = urlparse(base)
        root_url = f"{parsed.scheme}://{parsed.netloc}/"
        path_list = QUICK_ADMIN_PATHS if mode == "quick" else ADMIN_PATHS
        log(f"[+] Trying {len(path_list)} common admin-panel paths on {parsed.netloc} ...")

        def on_progress(checked, hit):
            with SCANS_LOCK:
                s["checked"] = checked
                if hit:
                    s["found"].append(hit)
            if hit:
                color = R if hit["status_code"] in (200, 301, 302) else B
                log(f"    [admin-scan] {hit['status_code']}  {hit['path']}", color)

        def cancel_check():
            with SCANS_LOCK:
                return s.get("cancel_requested", False)

        discover_admin_paths_async(root_url, on_progress, path_list, cancel_check=cancel_check)

        with SCANS_LOCK:
            s["found"] = sort_path_hits(s["found"])
            if s.get("cancel_requested"):
                s["cancelled"] = True

        log(f"[+] Admin-panel scan done for {url}: "
            f"{s['checked']}/{s['total']} checked, {len(s['found'])} found"
            + (" (stopped early by user)" if s.get("cancelled") else ""))

    except requests.exceptions.SSLError as e:
        log(f"[!] SSL error reaching site: {e}", R)
        with SCANS_LOCK:
            s["error"] = f"SSL error reaching site: {e}"
    except requests.exceptions.RequestException as e:
        log(f"[!] Could not reach site: {e}", R)
        with SCANS_LOCK:
            s["error"] = f"Could not reach site: {e}"
    except Exception as e:
        traceback.print_exc()
        with SCANS_LOCK:
            s["error"] = f"{type(e).__name__}: {e}"
    finally:
        with SCANS_LOCK:
            s["done"] = True


def run_website_scan_limited(scan_id, url, mode):
    with BATCH_SEMAPHORE:
        run_website_scan(scan_id, url, mode)


# ---------------------------------------------------------------------------
# Global error handler - no silent failures, every error is visible
# ---------------------------------------------------------------------------
@app.errorhandler(Exception)
def handle_error(e):
    traceback.print_exc()
    return jsonify({"error": f"{type(e).__name__}: {e}"}), 500


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.route("/")
def home():
    return Response(INDEX_HTML, mimetype="text/html")


@app.route("/api/scan_apk", methods=["POST"])
def scan_apk():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400
    f = request.files["file"]
    filename = f.filename or "upload.apk"
    log(f"[+] Scanning APK: {filename}")
    raw = f.read()

    try:
        findings = []
        file_count = 0
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            for name in z.namelist():
                file_count += 1
                try:
                    content = z.read(name)
                except Exception:
                    continue
                findings.extend(scan_bytes(content, name))
    except zipfile.BadZipFile:
        log(f"[!] {filename} is not a valid APK/ZIP file", R)
        return jsonify({"error": "Not a valid APK/ZIP file"}), 400

    findings = dedupe_sorted_findings(findings)
    if findings:
        log(f"[!] {len(findings)} potential secret(s) found in {filename}", R)
        for item in findings:
            log(f"    - {item['type']}: {item['value']}  (in {item['source']})", R)
    else:
        log(f"[+] No exposed secrets found in {filename}")

    return jsonify({
        "filename": filename, "count": len(findings), "findings": findings,
        "files_scanned": file_count,
    })


@app.route("/api/scan_website/start", methods=["POST"])
def scan_website_start():
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()
    mode = data.get("mode") if data.get("mode") in ("quick", "deep") else "deep"
    if not url:
        return jsonify({"error": "No URL provided"}), 400
    if not url.startswith("http"):
        url = "https://" + url

    scan_id = uuid.uuid4().hex
    with SCANS_LOCK:
        SCANS[scan_id] = fresh_scan_state(url, mode)
    th = threading.Thread(target=run_website_scan, args=(scan_id, url, mode), daemon=True)
    th.start()
    return jsonify({"scan_id": scan_id, "total": SCANS[scan_id]["total"], "mode": mode})


@app.route("/api/scan_website/progress/<scan_id>")
def scan_website_progress(scan_id):
    with SCANS_LOCK:
        s = SCANS.get(scan_id)
        if not s:
            return jsonify({"error": "Unknown scan id"}), 404
        return jsonify(dict(s))


@app.route("/api/scan_website/cancel/<scan_id>", methods=["POST"])
def scan_website_cancel(scan_id):
    with SCANS_LOCK:
        s = SCANS.get(scan_id)
        if not s:
            return jsonify({"error": "Unknown scan id"}), 404
        s["cancel_requested"] = True
    log(f"[!] Stop requested for scan {scan_id}", B)
    return jsonify({"ok": True})


@app.route("/api/check_path", methods=["POST"])
def check_path():
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()
    path = (data.get("path") or "").strip()
    if not url or not path:
        return jsonify({"error": "Provide both a site URL and a path"}), 400
    if not url.startswith("http"):
        url = "https://" + url
    if not path.startswith("/"):
        path = "/" + path

    parsed = urlparse(url)
    root = f"{parsed.scheme}://{parsed.netloc}/"
    target = urljoin(root, path)
    log(f"[+] Checking custom path: {target}")
    try:
        r = http_get(target, timeout=8, allow_redirects=False)
    except requests.exceptions.RequestException as e:
        log(f"[!] Could not reach path: {e}", R)
        return jsonify({"error": str(e)}), 400
    log(f"    [custom-path] {r.status_code}  {path}",
        R if r.status_code in (200, 301, 302) else B)
    return jsonify({"path": path, "url": target, "status_code": r.status_code})


@app.route("/api/scan_batch/start", methods=["POST"])
def scan_batch_start():
    data = request.get_json(silent=True) or {}
    urls = data.get("urls") or []
    mode = data.get("mode") if data.get("mode") in ("quick", "deep") else "deep"
    urls = [u.strip() for u in urls if u and u.strip()]
    if not urls:
        return jsonify({"error": "No URLs provided"}), 400
    if len(urls) > 25:
        return jsonify({"error": "Maximum 25 websites per batch"}), 400

    results = []
    for u in urls:
        full = u if u.startswith("http") else "https://" + u
        scan_id = uuid.uuid4().hex
        with SCANS_LOCK:
            SCANS[scan_id] = fresh_scan_state(full, mode)
        th = threading.Thread(target=run_website_scan_limited, args=(scan_id, full, mode), daemon=True)
        th.start()
        results.append({"url": full, "scan_id": scan_id})

    log(f"[+] Started batch scan of {len(results)} site(s) (max 2 running at once)")
    return jsonify({"scans": results})


COMMON_FIREBASE_SUBPATHS = [
    "users", "user", "data", "config", "settings", "messages", "chats",
    "posts", "products", "orders", "admin", "accounts",
]


@app.route("/api/firebase_check", methods=["POST"])
def firebase_check():
    """
    Read-only check: does this Firebase Realtime Database (root and common
    top-level nodes) allow anonymous public reads? Reports SECURE /
    VULNERABLE per path. Never stores, displays, or edits the project's
    actual data, and never attempts to write anything.
    """
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip().rstrip("/")
    if not url:
        return jsonify({"error": "No URL provided"}), 400
    if not url.startswith("http"):
        url = "https://" + url

    if "firebaseio.com" not in url and "firebasedatabase.app" not in url:
        return jsonify({
            "error": "This checks Firebase Realtime Database URLs only "
                     "(ending in .firebaseio.com or .firebasedatabase.app)."
        }), 400

    log(f"[+] Checking Firebase rules on {url} (root + {len(COMMON_FIREBASE_SUBPATHS)} common paths)")

    targets = [("(root)", url)] + [(p, url + "/" + p) for p in COMMON_FIREBASE_SUBPATHS]
    results = []
    any_open = False
    unreachable = 0

    for label, target in targets:
        test_url = target if target.endswith(".json") else target + ".json"
        try:
            r = http_get(test_url, timeout=8)
        except requests.exceptions.RequestException as e:
            results.append({"path": label, "status": "ERROR", "detail": str(e)})
            unreachable += 1
            continue

        body = r.text.strip()
        if r.status_code == 200 and body not in ("null", ""):
            results.append({"path": label, "status": "OPEN", "code": r.status_code})
            any_open = True
            log(f"    [firebase] OPEN  {label}", R)
        elif r.status_code in (401, 403):
            results.append({"path": label, "status": "CLOSED", "code": r.status_code})
            log(f"    [firebase] CLOSED  {label}")
        elif r.status_code == 200 and body == "null":
            results.append({"path": label, "status": "EMPTY", "code": r.status_code})
            log(f"    [firebase] EMPTY  {label}")
        else:
            results.append({"path": label, "status": "UNKNOWN", "code": r.status_code})
            log(f"    [firebase] UNKNOWN ({r.status_code})  {label}", B)

    if unreachable == len(targets):
        log(f"[!] Could not reach project at all: {url}", R)
        return jsonify({"error": f"Could not reach project: {results[0].get('detail')}"}), 400

    status = "VULNERABLE" if any_open else "SECURE"
    open_paths = [r["path"] for r in results if r["status"] == "OPEN"]
    if status == "VULNERABLE":
        message = (
            f"Public read access is OPEN on {len(open_paths)} path(s): "
            f"{', '.join(open_paths)}. This tool did not store or display the actual data."
        )
        log(f"[!] VULNERABLE - {len(open_paths)} open path(s) on {url}", R)
    else:
        message = "All checked paths rejected anonymous reads or returned no data."
        log(f"[+] SECURE on {url}")

    report_template = None
    if status == "VULNERABLE":
        report_template = (
            "Subject: Security report - public Firebase Realtime Database\n\n"
            f"Hi,\n\nWhile reviewing {url}, I found that the following path(s) allow "
            f"public read access: {', '.join(open_paths)}. I did not download or "
            "modify any data. Please review your security rules "
            "(Firebase Console > Realtime Database > Rules).\n\n"
            "Reported responsibly."
        )

    return jsonify({
        "url": url,
        "status": status,
        "message": message,
        "checked_paths": results,
        "report_template": report_template,
    })


@app.route("/api/network/scan_wifi", methods=["POST"])
def network_scan_wifi():
    log("[+] Scanning nearby Wi-Fi networks...")
    networks, error = scan_nearby_wifi()
    if error:
        log(f"[!] {error}", R)
        return jsonify({"error": error}), 400
    log(f"[+] Found {len(networks)} nearby Wi-Fi network(s)")
    return jsonify({"networks": networks})


@app.route("/api/network/scan_own", methods=["POST"])
def network_scan_own():
    log("[+] Scanning own local network for devices...")
    data, error = scan_own_network()
    if error:
        log(f"[!] {error}", R)
        return jsonify({"error": error}), 400
    return jsonify(data)


@app.route("/api/port_scan", methods=["POST"])
def port_scan():
    data = request.get_json(silent=True) or {}
    target = (data.get("url") or "").strip()
    if not target:
        return jsonify({"error": "No website URL provided"}), 400
    host = urlparse(target if "://" in target else "https://" + target).netloc or target
    host = host.split(":")[0]

    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror as e:
        log(f"[!] Could not resolve {host}: {e}", R)
        return jsonify({"error": f"Could not resolve host: {host}"}), 400

    ports = sorted(COMMON_PORTS.keys())
    log(f"[+] Port scanning {host} ({ip}) across {len(ports)} common ports...")
    results = scan_ports(ip, ports)
    open_count = sum(1 for r in results if r["status"] == "open")
    closed_count = sum(1 for r in results if r["status"] == "closed")
    filtered_count = sum(1 for r in results if r["status"] == "filtered")

    for r in results:
        if r["status"] == "open":
            log(f"    [port] OPEN  {r['port']}/{r['service']}" +
                (f"  - {r['banner']}" if r["banner"] else ""), R)
    log(f"[+] Port scan done for {host}: {open_count} open, {closed_count} closed, "
        f"{filtered_count} filtered")

    return jsonify({
        "host": host, "ip": ip, "total_ports": len(ports),
        "open_count": open_count, "closed_count": closed_count,
        "filtered_count": filtered_count, "results": results,
    })


# ---------------------------------------------------------------------------
# Frontend (single page, no external CDN - works fully offline)
# ---------------------------------------------------------------------------
INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>STRANGER</title>
<style>
  :root{
    --bg1:#05040c; --bg2:#120a28; --bg3:#061c24;
    --panel:rgba(255,255,255,0.06); --border:rgba(255,255,255,0.12);
    --text:#f1f1f5; --muted:#a9a9b8;
    --accent1:#5b8cff; --accent2:#9b6bff;
    --bad:#ff4d4d; --good:#3ddc84;
  }
  *{box-sizing:border-box;}
  html,body{height:100%;}
  body{
    margin:0; min-height:100vh; color:var(--text);
    font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
    padding:40px 16px 60px; position:relative; overflow-x:hidden;
    background:
      radial-gradient(900px 500px at 15% 10%, rgba(91,140,255,.18), transparent 60%),
      radial-gradient(900px 600px at 85% 15%, rgba(155,107,255,.20), transparent 60%),
      radial-gradient(800px 500px at 50% 90%, rgba(45,200,200,.12), transparent 60%),
      linear-gradient(180deg, var(--bg1), var(--bg2) 45%, var(--bg3));
    background-attachment:fixed;
  }
  #stars{position:fixed; inset:0; z-index:0; pointer-events:none;}
  .content{position:relative; z-index:1;}

  header{text-align:center; margin-bottom:34px;}
  header h1{
    font-family:Georgia,'Times New Roman',serif; font-weight:400;
    letter-spacing:16px; font-size:clamp(34px,8vw,64px); margin:0 0 14px;
    color:#f5f5fb; text-shadow:0 0 30px rgba(130,140,255,.35);
  }
  header p{
    color:var(--muted); font-size:12px; letter-spacing:2px;
    text-transform:uppercase; margin:0;
  }

  .grid{
    display:grid; gap:18px; max-width:980px; margin:0 auto 30px;
    grid-template-columns:repeat(auto-fit,minmax(230px,1fr));
  }
  .card{
    background:var(--panel); border:1px solid var(--border); border-radius:20px;
    padding:30px 22px; backdrop-filter:blur(14px); cursor:pointer; transition:.18s;
    text-align:center;
  }
  .card:hover{border-color:rgba(155,107,255,.6); transform:translateY(-3px);
    box-shadow:0 10px 30px rgba(91,140,255,.15);}
  .card svg{width:46px; height:46px; margin-bottom:16px;}
  .card h3{margin:0 0 8px; font-size:17px; letter-spacing:1px;}
  .card p{margin:0; font-size:12px; color:var(--muted); line-height:1.5;}

  .panel{
    max-width:860px; margin:20px auto; background:var(--panel); border:1px solid var(--border);
    border-radius:20px; padding:26px; display:none; backdrop-filter:blur(14px);
  }
  .panel.active{display:block;}
  .panel h2{margin-top:0; font-size:18px; letter-spacing:1px;}
  .row{display:flex; gap:10px; flex-wrap:wrap; margin:16px 0; align-items:center;}
  input[type=text], input[type=file], input[type=number], select{
    flex:1; min-width:160px; background:rgba(255,255,255,.05); border:1px solid var(--border);
    color:var(--text); padding:12px 14px; border-radius:12px; font-size:14px;
  }
  select option{background:#120a28; color:var(--text);}
  button.action{
    background:linear-gradient(135deg,var(--accent1),var(--accent2)); color:#fff; border:none;
    padding:12px 20px; border-radius:12px; font-weight:600; cursor:pointer; font-size:14px;
  }
  button.action:disabled{opacity:.5; cursor:default;}
  button.outline{
    background:transparent; border:1px solid var(--border); color:var(--text);
    padding:11px 18px; border-radius:12px; font-weight:600; cursor:pointer; font-size:13px;
  }
  button.stop{
    background:rgba(255,77,77,.15); border:1px solid rgba(255,77,77,.4); color:var(--bad);
    padding:8px 16px; border-radius:10px; font-weight:700; cursor:pointer; font-size:12px;
  }
  button.back{
    background:transparent; color:var(--muted); border:1px solid var(--border);
    padding:8px 14px; border-radius:10px; cursor:pointer; font-size:12px; margin-bottom:14px;
  }

  .mode-pick{display:flex; gap:12px; margin-top:16px;}
  .mode-btn{
    flex:1; background:rgba(255,255,255,.04); border:1px solid var(--border); border-radius:14px;
    padding:16px; text-align:center; cursor:pointer; transition:.15s;
  }
  .mode-btn:hover{border-color:rgba(155,107,255,.6);}
  .mode-btn b{display:block; font-size:14px; margin-bottom:4px;}
  .mode-btn span{font-size:11px; color:var(--muted);}

  .tabs{display:flex; gap:6px; margin-bottom:18px; border-bottom:1px solid var(--border); padding-bottom:0; flex-wrap:wrap;}
  .tab-btn{
    background:transparent; border:none; color:var(--muted); font-size:13px; font-weight:600;
    padding:10px 16px; cursor:pointer; border-bottom:2px solid transparent; letter-spacing:.5px;
  }
  .tab-btn.active{color:var(--text); border-bottom:2px solid var(--accent1);}
  .tab-content{display:none;}
  .tab-content.active{display:block;}

  .result{margin-top:14px;}
  .section-title{
    font-size:12px; letter-spacing:1px; color:var(--muted); text-transform:uppercase;
    margin:18px 0 8px; display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;
  }
  .finding, .path-hit{
    background:rgba(255,255,255,.04); border:1px solid var(--border); border-radius:12px;
    padding:12px 14px; margin-bottom:9px; display:flex; justify-content:space-between;
    align-items:center; gap:10px;
  }
  .finding .f-text, .path-hit .p-text{font-size:13px; word-break:break-all;}
  .finding .f-type{color:var(--accent1); font-size:11px; display:block; margin-bottom:3px; letter-spacing:.5px;}
  .path-hit .p-code{
    display:inline-block; min-width:34px; text-align:center; font-weight:700; font-size:11px;
    padding:3px 7px; border-radius:6px; margin-right:8px;
  }
  .code-200,.code-301,.code-302{background:rgba(255,77,77,.18); color:var(--bad);}
  .code-401,.code-403{background:rgba(255,255,255,.1); color:var(--muted);}
  .copy-btn{
    background:rgba(255,255,255,.06); color:var(--text); border:1px solid var(--border);
    border-radius:10px; padding:7px 12px; font-size:11px; cursor:pointer; white-space:nowrap;
  }
  .open-btn{
    background:rgba(255,255,255,.06); color:var(--text); border:1px solid var(--border);
    border-radius:10px; padding:7px 12px; font-size:11px; text-decoration:none; white-space:nowrap;
  }
  .status-badge{display:inline-block; padding:5px 14px; border-radius:999px; font-size:12px; font-weight:700; letter-spacing:.5px;}
  .status-vulnerable, .pill-open{background:rgba(255,77,77,.15); color:var(--bad);}
  .status-secure, .pill-closed, .pill-empty{background:rgba(61,220,132,.15); color:var(--good);}
  .status-unknown, .pill-unknown, .pill-error{background:rgba(255,255,255,.08); color:var(--muted);}
  .pill{display:inline-block; padding:3px 10px; border-radius:999px; font-size:11px; font-weight:700; margin-right:8px;}
  textarea{
    width:100%; min-height:120px; background:rgba(255,255,255,.04); border:1px solid var(--border);
    color:var(--text); border-radius:12px; padding:12px; font-size:12px; margin-top:12px;
  }
  .muted{color:var(--muted); font-size:12px; margin-top:8px; line-height:1.5;}
  .loading{color:var(--muted); font-size:13px;}
  .summary{font-size:13px; color:var(--text); margin-bottom:6px;}

  .progress-track{height:8px; background:rgba(255,255,255,.08); border-radius:999px; overflow:hidden; margin-top:10px;}
  .progress-fill{height:100%; background:linear-gradient(135deg,var(--accent1),var(--accent2)); transition:width .3s; width:0%;}

  table.techtable{width:100%; border-collapse:collapse; margin-top:6px;}
  table.techtable td{padding:8px 10px; border-bottom:1px solid var(--border); font-size:13px;}
  table.techtable td:first-child{color:var(--muted); width:40%;}

  .ghbtn{
    display:flex; align-items:center; justify-content:center; gap:10px;
    max-width:320px; margin:10px auto 0; background:var(--panel); border:1px solid var(--border);
    border-radius:999px; padding:13px 26px; backdrop-filter:blur(14px);
    color:var(--text); text-decoration:none; font-weight:600; font-size:14px; transition:.18s;
  }
  .ghbtn:hover{border-color:rgba(155,107,255,.6); transform:translateY(-2px);}
  .ghbtn svg{width:20px; height:20px;}
</style>
</head>
<body>
<canvas id="stars"></canvas>

<div class="content">
<header>
  <h1>STRANGER</h1>
  <p>THIS TOOL IS BUILD BY THE STRANGER FROM KITTENSECTEAM.</p>
</header>

<div class="grid" id="home">
  <div class="card" onclick="showPanel('apk')">
    <svg viewBox="0 0 24 24" fill="none" stroke="url(#g1)" stroke-width="1.6"><defs>
      <linearGradient id="g1" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#5b8cff"/><stop offset="1" stop-color="#9b6bff"/></linearGradient>
    </defs><path d="M12 2l8 4v6c0 5-3.4 8.4-8 10-4.6-1.6-8-5-8-10V6l8-4z" stroke-linejoin="round"/><path d="M8.5 12l2.4 2.5L15.5 9.5" stroke-linecap="round" stroke-linejoin="round"/></svg>
    <h3>SCAN APK</h3>
    <p>Find exposed Firebase URLs, API keys and other secrets hidden inside an APK file</p>
  </div>
  <div class="card" onclick="showPanel('web')">
    <svg viewBox="0 0 24 24" fill="none" stroke="url(#g2)" stroke-width="1.6"><defs>
      <linearGradient id="g2" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#5b8cff"/><stop offset="1" stop-color="#9b6bff"/></linearGradient>
    </defs><circle cx="10" cy="10" r="7"/><path d="M3 10h14M10 3c2.5 2 2.5 12 0 14M10 3c-2.5 2-2.5 12 0 14" /><line x1="15" y1="15" x2="21" y2="21" stroke-linecap="round"/></svg>
    <h3>SCAN WEBSITES</h3>
    <p>Secrets, tech stack, site info and admin-panel discovery - single or batch</p>
  </div>
  <div class="card" onclick="showPanel('fb')">
    <svg viewBox="0 0 24 24" fill="none" stroke="url(#g3)" stroke-width="1.6"><defs>
      <linearGradient id="g3" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#5b8cff"/><stop offset="1" stop-color="#9b6bff"/></linearGradient>
    </defs><path d="M12 2l8 4v6c0 5-3.4 8.4-8 10-4.6-1.6-8-5-8-10V6l8-4z" stroke-linejoin="round"/><path d="M12 7c2 2 2.5 3.5 1.2 5.2-.3-1-1-1.2-1.2-.7-.3.8.2 1.3-.2 2-.9-.3-1.5-1.3-1.3-2.3.1-.7.6-1 .4-1.7C10.5 8.7 11 7.8 12 7z" stroke-linejoin="round"/></svg>
    <h3>FIREBASE RULES CHECK</h3>
    <p>Audit a Firebase Realtime Database's root and common paths for public access</p>
  </div>
  <div class="card" onclick="showPanel('net')">
    <svg viewBox="0 0 24 24" fill="none" stroke="url(#g4)" stroke-width="1.6"><defs>
      <linearGradient id="g4" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#5b8cff"/><stop offset="1" stop-color="#9b6bff"/></linearGradient>
    </defs><path d="M12 20h.01M8.5 16.5a5 5 0 0 1 7 0M5.5 13a9 9 0 0 1 13 0M2.5 9.5a13 13 0 0 1 19 0" stroke-linecap="round" stroke-linejoin="round"/></svg>
    <h3>NETWORK SCANNER</h3>
    <p>Scan nearby Wi-Fi signal strength or discover devices on your own network</p>
  </div>
  <div class="card" onclick="showPanel('port')">
    <svg viewBox="0 0 24 24" fill="none" stroke="url(#g5)" stroke-width="1.6"><defs>
      <linearGradient id="g5" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#5b8cff"/><stop offset="1" stop-color="#9b6bff"/></linearGradient>
    </defs><rect x="3" y="8" width="18" height="8" rx="2"/><circle cx="7.5" cy="12" r="1" fill="url(#g5)" stroke="none"/><circle cx="12" cy="12" r="1" fill="url(#g5)" stroke="none"/><circle cx="16.5" cy="12" r="1" fill="url(#g5)" stroke="none"/></svg>
    <h3>WEBSITE PORT SCANNER</h3>
    <p>Find a site's IP, open/closed ports and the services running on them</p>
  </div>
</div>

<!-- APK panel -->
<div class="panel" id="panel-apk">
  <button class="back" onclick="showHome()">&larr; back</button>
  <h2>SCAN APK</h2>
  <div class="tabs">
    <button class="tab-btn active" data-tab="scan" onclick="activateTab('apk','scan')">Scan</button>
    <button class="tab-btn" data-tab="results" onclick="activateTab('apk','results')">Results</button>
  </div>
  <div class="tab-content active" data-tab="scan">
    <div class="row">
      <input type="file" id="apkFile" accept=".apk,.zip">
      <button class="action" id="apkBtn" onclick="scanApk()">Scan</button>
    </div>
    <div class="muted">Scans every file inside the APK for Firebase URLs, API keys, tokens, private keys and other exposed secrets.</div>
  </div>
  <div class="tab-content" data-tab="results">
    <div class="result" id="apkResult"><div class="muted">No scan run yet.</div></div>
  </div>
</div>

<!-- Website panel -->
<div class="panel" id="panel-web">
  <button class="back" onclick="showHome()">&larr; back</button>
  <h2>SCAN WEBSITES</h2>
  <div class="tabs">
    <button class="tab-btn active" data-tab="scan" onclick="activateTab('web','scan')">Scan</button>
    <button class="tab-btn" data-tab="results" onclick="activateTab('web','results')">Results</button>
    <button class="tab-btn" data-tab="info" onclick="activateTab('web','info')">Info</button>
  </div>

  <div class="tab-content active" data-tab="scan">
    <div class="row">
      <input type="text" id="webUrl" placeholder="https://example.com">
      <button class="action" id="webBtn" onclick="beginScanFlow()">Scan</button>
    </div>

    <div id="modePick" class="mode-pick" style="display:none">
      <div class="mode-btn" onclick="startSingleScan('quick')">
        <b>QUICK MODE</b><span>~450 common paths - fast overview</span>
      </div>
      <div class="mode-btn" onclick="startSingleScan('deep')">
        <b>DEEP MODE</b><span>13,000+ paths - thorough, takes longer</span>
      </div>
    </div>

    <div class="muted">Scans the page and linked scripts for hardcoded credentials, detects the tech stack, gathers site info, then discovers admin panels. A progress bar shows live status, and you can stop at any time.</div>

    <div class="section-title">Try a Specific Path</div>
    <div class="row">
      <input type="text" id="customPath" placeholder="/some/custom-path">
      <button class="outline" onclick="tryCustomPath()">Try</button>
    </div>
    <div class="result" id="customPathResult"></div>

    <div class="section-title">
      Scan Multiple Websites
    </div>
    <div class="row">
      <input type="number" id="batchCount" min="1" max="25" placeholder="How many websites? (max 25)">
      <button class="outline" onclick="setupBatchFields()">Set</button>
    </div>
    <div id="batchFields"></div>
    <div class="row" id="batchScanRow" style="display:none">
      <button class="action" onclick="startBatchScan('quick')">Scan All (Quick)</button>
      <button class="action" onclick="startBatchScan('deep')">Scan All (Deep)</button>
    </div>
  </div>

  <div class="tab-content" data-tab="results">
    <div class="row" id="siteSelectorRow" style="display:none">
      <select id="siteSelector" onchange="renderSelectedSite()"></select>
    </div>
    <div class="result" id="webResult"><div class="muted">No scan run yet.</div></div>
  </div>

  <div class="tab-content" data-tab="info">
    <div class="result" id="webInfo"><div class="muted">No scan run yet.</div></div>
  </div>
</div>

<!-- Firebase panel -->
<div class="panel" id="panel-fb">
  <button class="back" onclick="showHome()">&larr; back</button>
  <h2>FIREBASE RULES CHECK</h2>
  <div class="tabs">
    <button class="tab-btn active" data-tab="scan" onclick="activateTab('fb','scan')">Scan</button>
    <button class="tab-btn" data-tab="results" onclick="activateTab('fb','results')">Results</button>
  </div>
  <div class="tab-content active" data-tab="scan">
    <div class="row">
      <input type="text" id="fbUrl" placeholder="https://your-project.firebaseio.com">
      <button class="action" id="fbBtn" onclick="checkFirebase()">Check</button>
    </div>
    <div class="muted">Read-only check for Realtime Database URLs (*.firebaseio.com / *.firebasedatabase.app). Checks the root plus common top-level paths (users, data, config, etc). It never downloads, displays or edits the project's data. Use only on your own projects or projects you are authorized to test.</div>
  </div>
  <div class="tab-content" data-tab="results">
    <div class="result" id="fbResult"><div class="muted">No check run yet.</div></div>
  </div>
</div>

<!-- Network Scanner panel -->
<div class="panel" id="panel-net">
  <button class="back" onclick="showHome()">&larr; back</button>
  <h2>NETWORK SCANNER</h2>
  <div class="mode-pick">
    <div class="mode-btn" onclick="scanNearbyWifi()">
      <b>SCAN WIFI's</b><span>Nearby networks &amp; signal strength</span>
    </div>
    <div class="mode-btn" onclick="scanOwnWifi()">
      <b>SCAN OWN WIFI</b><span>Devices connected to your own network</span>
    </div>
  </div>
  <div class="result" id="netResult"><div class="muted">Pick an option above.</div></div>
</div>

<!-- Website Port Scanner panel -->
<div class="panel" id="panel-port">
  <button class="back" onclick="showHome()">&larr; back</button>
  <h2>WEBSITE PORT SCANNER</h2>
  <div class="row">
    <input type="text" id="portUrl" placeholder="https://example.com">
    <button class="action" id="portBtn" onclick="scanPorts()">Scan</button>
  </div>
  <div class="muted">Checks 100 common ports with a plain TCP connection (the same kind of check any browser makes) - no exploits, no login attempts. Use only on your own servers or systems you're authorized to test.</div>
  <div class="result" id="portResult"></div>
</div>

<a class="ghbtn" href="https://github.com/kittensecteam" target="_blank" rel="noopener noreferrer">
  <svg viewBox="0 0 16 16" fill="currentColor"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38
    0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01
    1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95
    0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82a7.6 7.6 0 0 1 4 0c1.53-1.04
    2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54
    1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z"/></svg>
  GitHub - KITTENSECTEAM
</a>

</div>

<script>
(function(){
  const c = document.getElementById('stars');
  const ctx = c.getContext('2d');
  let stars = [];
  function resize(){
    c.width = window.innerWidth; c.height = window.innerHeight;
    stars = Array.from({length: 120}, () => ({
      x: Math.random()*c.width, y: Math.random()*c.height,
      r: Math.random()*1.2+0.2, a: Math.random(), speed: Math.random()*0.015+0.003
    }));
  }
  function tick(){
    ctx.clearRect(0,0,c.width,c.height);
    for(const s of stars){
      s.a += s.speed;
      const op = 0.4 + 0.4*Math.sin(s.a);
      ctx.fillStyle = `rgba(255,255,255,${op})`;
      ctx.beginPath(); ctx.arc(s.x, s.y, s.r, 0, Math.PI*2); ctx.fill();
    }
    requestAnimationFrame(tick);
  }
  window.addEventListener('resize', resize);
  resize(); tick();
})();

function showPanel(name){
  document.getElementById('home').style.display = 'none';
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.getElementById('panel-' + name).classList.add('active');
}
function showHome(){
  document.getElementById('home').style.display = 'grid';
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
}
function activateTab(panel, tab){
  const root = document.getElementById('panel-' + panel);
  root.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
  root.querySelectorAll('.tab-content').forEach(c => c.classList.toggle('active', c.dataset.tab === tab));
}
function copyText(txt, btn){
  navigator.clipboard.writeText(txt).then(() => {
    const old = btn.textContent;
    btn.textContent = 'Copied!';
    setTimeout(() => btn.textContent = old, 1200);
  });
}
function escapeHtml(s){
  return String(s).replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
}
function renderFindingsInto(container, findings){
  if(!findings.length){
    container.innerHTML = '<div class="muted">No exposed secrets found.</div>';
    return;
  }
  container.innerHTML = '';
  findings.forEach(f => {
    const div = document.createElement('div');
    div.className = 'finding';
    div.innerHTML = `
      <div class="f-text"><span class="f-type">${escapeHtml(f.type)}</span>${escapeHtml(f.value)}</div>
      <button class="copy-btn">Copy</button>
    `;
    div.querySelector('.copy-btn').onclick = (e) => copyText(f.value, e.target);
    container.appendChild(div);
  });
}
function renderAdminPathsInto(container, hits, filterCode){
  const shown = filterCode === 'all' ? hits : hits.filter(h => String(h.status_code) === filterCode);
  if(!shown.length){
    container.innerHTML = '<div class="muted">No admin panel paths match.</div>';
    return;
  }
  container.innerHTML = '';
  shown.forEach(h => {
    const div = document.createElement('div');
    div.className = 'path-hit';
    div.innerHTML = `
      <div class="p-text"><span class="p-code code-${h.status_code}">${h.status_code}</span>${escapeHtml(h.path)}</div>
      <div class="row" style="margin:0; gap:6px;">
        <a class="open-btn" href="${h.url}" target="_blank" rel="noopener noreferrer">Open</a>
        <button class="copy-btn">Copy</button>
      </div>
    `;
    div.querySelector('.copy-btn').onclick = (e) => copyText(h.url, e.target);
    container.appendChild(div);
  });
}
function renderInfoInto(container, info){
  if(!info || Object.keys(info).length === 0){ container.innerHTML = '<div class="muted">No info gathered.</div>'; return; }
  const sections = [
    ['App Store Links', info.app_links],
    ['Downloadable Files', info.files],
    ['Social Media Links', info.social_links],
    ['Email Addresses', info.emails],
    ['Phone Numbers (tel: links)', info.phones],
  ];
  let html = '';
  let any = false;
  sections.forEach(([title, items]) => {
    if(items && items.length){
      any = true;
      html += `<div class="section-title">${title} (${items.length})</div>`;
      items.forEach(it => {
        html += `<div class="finding"><div class="f-text">${escapeHtml(it)}</div><button class="copy-btn" onclick='copyText(${JSON.stringify(it)}, this)'>Copy</button></div>`;
      });
    }
  });
  if(info.external_links && info.external_links.length){
    any = true;
    const extra = info.external_links_total > info.external_links.length
      ? ` (showing ${info.external_links.length} of ${info.external_links_total})` : '';
    html += `<div class="section-title">External Websites Mentioned${extra}</div>`;
    info.external_links.forEach(it => {
      html += `<div class="finding"><div class="f-text">${escapeHtml(it)}</div><button class="copy-btn" onclick='copyText(${JSON.stringify(it)}, this)'>Copy</button></div>`;
    });
  }
  container.innerHTML = any ? html : '<div class="muted">Nothing found.</div>';
}
function renderTechTable(technologies){
  if(!technologies || !technologies.length) return '<div class="muted">No technologies detected.</div>';
  let rows = technologies.map(t => `<tr><td>${escapeHtml(t.category)}</td><td>${escapeHtml(t.name)}</td></tr>`).join('');
  return `<table class="techtable">${rows}</table>`;
}
function setBusy(btn, busy){ btn.disabled = busy; }

// ---------------- APK ----------------
async function scanApk(){
  const fileInput = document.getElementById('apkFile');
  const result = document.getElementById('apkResult');
  const btn = document.getElementById('apkBtn');
  if(!fileInput.files.length){ result.innerHTML = '<div class="muted">Choose an APK first.</div>'; activateTab('apk','results'); return; }
  result.innerHTML = '<div class="loading">Scanning...</div>';
  activateTab('apk','results');
  setBusy(btn, true);
  const fd = new FormData();
  fd.append('file', fileInput.files[0]);
  try{
    const res = await fetch('/api/scan_apk', {method:'POST', body:fd});
    const data = await res.json();
    if(data.error){ result.innerHTML = `<div class="muted">Error: ${escapeHtml(data.error)}</div>`; return; }
    result.innerHTML = `<div class="summary">File: ${escapeHtml(data.filename)} | Files scanned: ${data.files_scanned} | Secrets found: ${data.count}</div>
      <div class="result" id="apkFindings"></div>`;
    renderFindingsInto(document.getElementById('apkFindings'), data.findings);
  }catch(e){ result.innerHTML = `<div class="muted">Request failed: ${escapeHtml(String(e))}</div>`; }
  finally{ setBusy(btn, false); }
}

// ---------------- Website: shared state ----------------
const siteData = {};      // scan_id -> latest poll data
const sitePollers = {};   // scan_id -> interval id
let activeFilter = 'all';

function beginScanFlow(){
  const url = document.getElementById('webUrl').value.trim();
  if(!url){ alert('Enter a website URL first.'); return; }
  document.getElementById('modePick').style.display = 'flex';
}

function renderProgress(container, checked, total, scanId, cancelled){
  const pct = total ? Math.min(100, Math.round(checked/total*100)) : 0;
  const stopNote = cancelled ? '<div class="muted">Stopped by user - showing partial results.</div>' : '';
  container.innerHTML = `
    ${stopNote}
    <div class="muted">Checking admin paths: ${checked} / ${total} (${pct}%)</div>
    <div class="progress-track"><div class="progress-fill" style="width:${pct}%"></div></div>
    <button class="stop" style="margin-top:10px" onclick="stopScan('${scanId}')">Stop Scan</button>
  `;
}

async function stopScan(scanId){
  try{ await fetch('/api/scan_website/cancel/' + scanId, {method:'POST'}); }catch(e){}
}

function buildResultHtml(data){
  if(data.error){
    return `<div class="muted">Error: ${escapeHtml(data.error)}</div>`;
  }
  const filterBar = `
    <div class="section-title">
      Admin Panel Paths Found (${data.found.length})
      <select onchange="activeFilter=this.value; renderSelectedSite();" style="max-width:160px; padding:6px 10px; font-size:12px;">
        <option value="all" ${activeFilter==='all'?'selected':''}>All codes</option>
        <option value="200" ${activeFilter==='200'?'selected':''}>200 only</option>
        <option value="301" ${activeFilter==='301'?'selected':''}>301 only</option>
        <option value="302" ${activeFilter==='302'?'selected':''}>302 only</option>
        <option value="401" ${activeFilter==='401'?'selected':''}>401 only</option>
        <option value="403" ${activeFilter==='403'?'selected':''}>403 only</option>
      </select>
    </div>
    <div id="webAdminPaths_${data._scanId}"></div>
  `;
  return `
    <div class="summary">Target: ${escapeHtml(data.url)} | Mode: ${data.mode} | HTTP ${data.status_code} | Scripts checked: ${data.scanned_scripts} | Admin paths checked: ${data.checked}/${data.total}</div>
    ${data.cancelled ? '<div class="muted">Stopped early by user - results below are partial.</div>' : ''}
    <div class="section-title">Technology / Stack Detected</div>
    ${renderTechTable(data.technologies)}
    <div class="section-title">Hardcoded Secrets (${data.findings.length}) - most critical first</div>
    <div id="webSecrets_${data._scanId}"></div>
    ${filterBar}
    <button class="action" style="margin-top:14px" onclick="openReportOwner('${data._scanId}')">Report Owner</button>
    <div id="reportOwnerBox_${data._scanId}"></div>
  `;
}

function renderSelectedSite(){
  const sel = document.getElementById('siteSelector');
  const scanId = sel && sel.value ? sel.value : Object.keys(siteData)[0];
  if(!scanId) return;
  const data = siteData[scanId];
  if(!data) return;
  data._scanId = scanId;
  const result = document.getElementById('webResult');
  const info = document.getElementById('webInfo');

  if(!data.done){
    renderProgress(result, data.checked, data.total, scanId, data.cancelled);
    info.innerHTML = '<div class="muted">Scan still running...</div>';
    return;
  }
  result.innerHTML = buildResultHtml(data);
  if(!data.error){
    renderFindingsInto(document.getElementById('webSecrets_' + scanId), data.findings);
    renderAdminPathsInto(document.getElementById('webAdminPaths_' + scanId), data.found, activeFilter);
  }
  renderInfoInto(info, data.info);
}

function updateSiteSelector(){
  const ids = Object.keys(siteData);
  const row = document.getElementById('siteSelectorRow');
  const sel = document.getElementById('siteSelector');
  if(ids.length <= 1){ row.style.display = 'none'; return; }
  row.style.display = 'flex';
  const current = sel.value;
  sel.innerHTML = ids.map(id => {
    const d = siteData[id];
    const label = (d.url || id).replace(/^https?:\/\//,'');
    const status = d.done ? (d.error ? 'error' : 'done') : 'scanning...';
    return `<option value="${id}">${escapeHtml(label)} (${status})</option>`;
  }).join('');
  if(current && ids.includes(current)) sel.value = current;
}

function pollOne(scanId){
  if(sitePollers[scanId]) return;
  sitePollers[scanId] = setInterval(async () => {
    try{
      const res = await fetch('/api/scan_website/progress/' + scanId);
      const data = await res.json();
      siteData[scanId] = data;
      updateSiteSelector();
      renderSelectedSite();
      if(data.done){
        clearInterval(sitePollers[scanId]);
        delete sitePollers[scanId];
      }
    }catch(e){
      clearInterval(sitePollers[scanId]);
      delete sitePollers[scanId];
    }
  }, 1000);
}

async function startSingleScan(mode){
  const url = document.getElementById('webUrl').value.trim();
  const btn = document.getElementById('webBtn');
  document.getElementById('modePick').style.display = 'none';
  Object.keys(siteData).forEach(k => delete siteData[k]);
  activateTab('web','results');
  setBusy(btn, true);
  try{
    const startRes = await fetch('/api/scan_website/start', {
      method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({url, mode})
    });
    const startData = await startRes.json();
    if(startData.error){
      document.getElementById('webResult').innerHTML = `<div class="muted">Error: ${escapeHtml(startData.error)}</div>`;
      return;
    }
    siteData[startData.scan_id] = {done:false, checked:0, total:startData.total, url, mode};
    updateSiteSelector();
    pollOne(startData.scan_id);
  }catch(e){
    document.getElementById('webResult').innerHTML = `<div class="muted">Request failed: ${escapeHtml(String(e))}</div>`;
  }finally{ setBusy(btn, false); }
}

// ---------------- Custom path tester ----------------
async function tryCustomPath(){
  const url = document.getElementById('webUrl').value.trim();
  const path = document.getElementById('customPath').value.trim();
  const box = document.getElementById('customPathResult');
  if(!url || !path){ box.innerHTML = '<div class="muted">Enter both the website URL above and a path.</div>'; return; }
  box.innerHTML = '<div class="loading">Checking...</div>';
  try{
    const res = await fetch('/api/check_path', {
      method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({url, path})
    });
    const data = await res.json();
    if(data.error){ box.innerHTML = `<div class="muted">Error: ${escapeHtml(data.error)}</div>`; return; }
    box.innerHTML = `<div class="path-hit">
      <div class="p-text"><span class="p-code code-${data.status_code}">${data.status_code}</span>${escapeHtml(data.path)}</div>
      <a class="open-btn" href="${data.url}" target="_blank" rel="noopener noreferrer">Open</a>
    </div>`;
  }catch(e){ box.innerHTML = `<div class="muted">Request failed: ${escapeHtml(String(e))}</div>`; }
}

// ---------------- Batch scanning ----------------
function setupBatchFields(){
  const n = parseInt(document.getElementById('batchCount').value, 10);
  const wrap = document.getElementById('batchFields');
  const scanRow = document.getElementById('batchScanRow');
  if(!n || n < 1 || n > 25){ wrap.innerHTML = '<div class="muted">Enter a number between 1 and 25.</div>'; scanRow.style.display='none'; return; }
  let html = '';
  for(let i=1;i<=n;i++){
    html += `<div class="row"><input type="text" class="batchUrl" placeholder="Website #${i} URL"></div>`;
  }
  wrap.innerHTML = html;
  scanRow.style.display = 'flex';
}

async function startBatchScan(mode){
  const inputs = Array.from(document.querySelectorAll('.batchUrl'));
  const urls = inputs.map(i => i.value.trim()).filter(Boolean);
  if(!urls.length){ alert('Enter at least one website URL.'); return; }
  activateTab('web','results');
  document.getElementById('webResult').innerHTML = '<div class="loading">Starting batch scan...</div>';
  Object.keys(siteData).forEach(k => delete siteData[k]);
  try{
    const res = await fetch('/api/scan_batch/start', {
      method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({urls, mode})
    });
    const data = await res.json();
    if(data.error){ document.getElementById('webResult').innerHTML = `<div class="muted">Error: ${escapeHtml(data.error)}</div>`; return; }
    data.scans.forEach(s => {
      siteData[s.scan_id] = {done:false, checked:0, total:0, url:s.url, mode};
      pollOne(s.scan_id);
    });
    updateSiteSelector();
    renderSelectedSite();
  }catch(e){
    document.getElementById('webResult').innerHTML = `<div class="muted">Request failed: ${escapeHtml(String(e))}</div>`;
  }
}

// ---------------- Report Owner ----------------
function openReportOwner(scanId){
  const box = document.getElementById('reportOwnerBox_' + scanId);
  if(!box) return;
  box.innerHTML = `
    <div class="row">
      <select id="reportType_${scanId}" style="max-width:140px">
        <option value="email">Email</option>
        <option value="phone">Phone (SMS)</option>
      </select>
      <input type="text" id="reportTarget_${scanId}" placeholder="owner@example.com or +1 555 123 4567">
      <button class="action" onclick="sendReport('${scanId}')">Prepare &amp; Open</button>
    </div>
    <div class="muted">This fills your phone's own Mail or Messages app with a ready-to-send report - you still tap send yourself.</div>
  `;
}
function buildReportText(data){
  const lines = [];
  lines.push(`Security review of ${data.url}`);
  if(data.findings && data.findings.length){
    lines.push(`- ${data.findings.length} exposed secret(s) found, most critical: ${data.findings[0].type}`);
  }
  if(data.found && data.found.length){
    const open200 = data.found.filter(h => h.status_code === 200).length;
    lines.push(`- ${data.found.length} admin/sensitive path(s) responded (${open200} directly reachable)`);
  }
  if(!(data.findings && data.findings.length) && !(data.found && data.found.length)){
    lines.push('- No major issues found in this scan.');
  }
  lines.push('Please review and fix as appropriate. Reported responsibly.');
  return lines.join('\n');
}
function sendReport(scanId){
  const type = document.getElementById('reportType_' + scanId).value;
  const target = document.getElementById('reportTarget_' + scanId).value.trim();
  if(!target){ alert('Enter an email or phone number first.'); return; }
  const data = siteData[scanId];
  const body = buildReportText(data);
  if(type === 'email'){
    const subject = encodeURIComponent('Security report: ' + data.url);
    window.location.href = `mailto:${encodeURIComponent(target)}?subject=${subject}&body=${encodeURIComponent(body)}`;
  } else {
    const num = target.replace(/[^0-9+]/g, '');
    window.location.href = `sms:${num}?body=${encodeURIComponent(body)}`;
  }
}

// ---------------- Firebase ----------------
function pillClass(status){
  if(status === 'OPEN') return 'pill-open';
  if(status === 'CLOSED') return 'pill-closed';
  if(status === 'EMPTY') return 'pill-empty';
  if(status === 'ERROR') return 'pill-error';
  return 'pill-unknown';
}
async function checkFirebase(){
  const url = document.getElementById('fbUrl').value.trim();
  const result = document.getElementById('fbResult');
  const btn = document.getElementById('fbBtn');
  if(!url){ result.innerHTML = '<div class="muted">Enter a Firebase URL first.</div>'; activateTab('fb','results'); return; }
  result.innerHTML = '<div class="loading">Checking root and common paths...</div>';
  activateTab('fb','results');
  setBusy(btn, true);
  try{
    const res = await fetch('/api/firebase_check', {
      method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({url})
    });
    const data = await res.json();
    if(data.error){ result.innerHTML = `<div class="muted">Error: ${escapeHtml(data.error)}</div>`; return; }
    const cls = data.status === 'VULNERABLE' ? 'status-vulnerable' : (data.status === 'SECURE' ? 'status-secure' : 'status-unknown');
    let html = `<span class="status-badge ${cls}">${data.status}</span>
      <div class="muted" style="margin-top:10px">${escapeHtml(data.message)}</div>
      <div class="section-title">Paths Checked</div>`;
    data.checked_paths.forEach(p => {
      html += `<div class="finding"><div class="f-text"><span class="pill ${pillClass(p.status)}">${p.status}</span>${escapeHtml(p.path)}</div></div>`;
    });
    if(data.report_template){
      html += `<textarea readonly>${escapeHtml(data.report_template)}</textarea>
        <button class="copy-btn" style="margin-top:8px" onclick='copyText(${JSON.stringify(data.report_template)}, this)'>Copy report</button>`;
    }
    result.innerHTML = html;
  }catch(e){ result.innerHTML = `<div class="muted">Request failed: ${escapeHtml(String(e))}</div>`; }
  finally{ setBusy(btn, false); }
}

// ---------------- Network Scanner ----------------
function signalBar(rssi){
  if(rssi == null) return '';
  const pct = Math.max(0, Math.min(100, (rssi + 100) * 2));
  return `<div class="progress-track" style="margin-top:4px;max-width:140px"><div class="progress-fill" style="width:${pct}%"></div></div>`;
}
async function scanNearbyWifi(){
  const result = document.getElementById('netResult');
  result.innerHTML = '<div class="loading">Scanning nearby Wi-Fi networks...</div>';
  try{
    const res = await fetch('/api/network/scan_wifi', {method:'POST'});
    const data = await res.json();
    if(data.error){ result.innerHTML = `<div class="muted">${escapeHtml(data.error)}</div>`; return; }
    if(!data.networks.length){ result.innerHTML = '<div class="muted">No networks found.</div>'; return; }
    let html = `<div class="section-title">Nearby Wi-Fi Networks (${data.networks.length})</div>`;
    data.networks.forEach(n => {
      html += `<div class="finding">
        <div class="f-text"><span class="f-type">${escapeHtml(n.signal)} (${n.rssi} dBm)</span>
          ${escapeHtml(n.ssid)} <span class="muted">${escapeHtml(n.bssid)}</span>
          ${signalBar(n.rssi)}
        </div>
      </div>`;
    });
    result.innerHTML = html;
  }catch(e){ result.innerHTML = `<div class="muted">Request failed: ${escapeHtml(String(e))}</div>`; }
}
async function scanOwnWifi(){
  const result = document.getElementById('netResult');
  result.innerHTML = '<div class="loading">Pinging your local network (this can take a few seconds)...</div>';
  try{
    const res = await fetch('/api/network/scan_own', {method:'POST'});
    const data = await res.json();
    if(data.error){ result.innerHTML = `<div class="muted">${escapeHtml(data.error)}</div>`; return; }
    let html = `<div class="summary">Network: ${escapeHtml(data.subnet)} | Your IP: ${escapeHtml(data.own_ip)} | Method: ${escapeHtml(data.method || 'unknown')}</div>
      <div class="section-title">Devices Found (${data.devices.length})</div>`;
    if(!data.devices.length){
      html += '<div class="muted">No devices responded to ping. Some routers block device-to-device ping, which would hide results here.</div>';
    }
    data.devices.forEach(d => {
      html += `<div class="finding">
        <div class="f-text"><span class="f-type">${escapeHtml(d.ip)}${d.is_you ? ' (this device)' : ''}</span>
          MAC: ${escapeHtml(d.mac)} | Hostname: ${escapeHtml(d.hostname)}</div>
      </div>`;
    });
    result.innerHTML = html;
  }catch(e){ result.innerHTML = `<div class="muted">Request failed: ${escapeHtml(String(e))}</div>`; }
}

// ---------------- Website Port Scanner ----------------
async function scanPorts(){
  const url = document.getElementById('portUrl').value.trim();
  const result = document.getElementById('portResult');
  const btn = document.getElementById('portBtn');
  if(!url){ result.innerHTML = '<div class="muted">Enter a website URL first.</div>'; return; }
  result.innerHTML = '<div class="loading">Scanning 100 common ports...</div>';
  setBusy(btn, true);
  try{
    const res = await fetch('/api/port_scan', {
      method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({url})
    });
    const data = await res.json();
    if(data.error){ result.innerHTML = `<div class="muted">Error: ${escapeHtml(data.error)}</div>`; return; }
    let html = `<div class="summary">Host: ${escapeHtml(data.host)} | IP: ${escapeHtml(data.ip)} | Ports checked: ${data.total_ports} | Open: ${data.open_count} | Closed: ${data.closed_count} | Filtered: ${data.filtered_count}</div>
      <table class="techtable">`;
    data.results.forEach(r => {
      const cls = r.status === 'open' ? 'pill-open' : (r.status === 'closed' ? 'pill-closed' : 'pill-unknown');
      html += `<tr><td><span class="pill ${cls}">${r.status}</span>${r.port}</td><td>${escapeHtml(r.service)}${r.banner ? ' - ' + escapeHtml(r.banner) : ''}</td></tr>`;
    });
    html += '</table>';
    result.innerHTML = html;
  }catch(e){ result.innerHTML = `<div class="muted">Request failed: ${escapeHtml(String(e))}</div>`; }
  finally{ setBusy(btn, false); }
}
</script>
</body>
</html>
"""

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    os.system("clear" if os.name != "nt" else "cls")
    print(f"{R}{BANNER}{N}")
    print(f"{C}THIS TOOL IS BUILD BY THE STRANGER FROM KITTENSECTEAM.{N}\n")

    PORT = 8080
    url = f"http://127.0.0.1:{PORT}"
    log("[+] Starting local server...")
    log(f"[+] Open this link in your browser: {url}", B)
    print()

    try:
        subprocess.run(["termux-open-url", url], check=True,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    app.run(host="127.0.0.1", port=PORT, debug=False, threaded=True)
