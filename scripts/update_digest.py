#!/usr/bin/env python3
"""Fetch Cybersecurity, CISA KEV/CVE, Cisco PSIRT & Networking feeds into README/archive/JSON."""

from __future__ import annotations

import hashlib
import html
import json
import re
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ARCHIVE_DIR = ROOT / "archive"
DATA_DIR = ROOT / "data"
STATE_FILE = DATA_DIR / "state.json"
LATEST_JSON = DATA_DIR / "latest.json"
README_FILE = ROOT / "README.md"

BAKU_TZ = timezone(timedelta(hours=4))
USER_AGENT = "s3bu7i-daily-sec-digest/1.0 (+https://github.com/s3bu7i/daily-sec-digest)"

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
RSS_FEEDS = {
    "cisco": ("Cisco Security Advisories (PSIRT)", "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml", 6),
    "thn": ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", 6),
    "bleeping": ("BleepingComputer", "https://www.bleepingcomputer.com/feed/", 6),
    "darkreading": ("Dark Reading", "https://www.darkreading.com/rss.xml", 6),
    "packetpushers": ("Packet Pushers (Networking)", "https://packetpushers.net/feed/", 6),
}


def fetch_bytes(url: str, timeout: int = 25) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def clean_text(raw: str | None, max_len: int = 140) -> str:
    if not raw:
        return ""
    text = html.unescape(re.sub(r"<[^>]+>", " ", raw))
    text = re.sub(r"\s+", " ", text).strip()
    text = text.replace("|", "\\|")
    if len(text) > max_len:
        text = text[: max_len - 1].rstrip() + "…"
    return text


def format_pub_date(raw: str | None) -> str:
    if not raw:
        return ""
    raw = raw.strip()
    try:
        dt = parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(BAKU_TZ).strftime("%Y-%m-%d %H:%M")
    except Exception:
        pass
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(BAKU_TZ).strftime("%Y-%m-%d %H:%M")
    except Exception:
        return clean_text(raw, 20)


def fetch_cisa_kev(limit: int = 10) -> tuple[list[dict], str]:
    payload = json.loads(fetch_bytes(CISA_KEV_URL).decode("utf-8", errors="replace"))
    vulns = payload.get("vulnerabilities", [])
    vulns.sort(key=lambda v: (v.get("dateAdded", ""), v.get("cveID", "")), reverse=True)
    items = []
    for v in vulns[:limit]:
        cve = clean_text(v.get("cveID"), 40)
        items.append(
            {
                "cve": cve,
                "vendor": clean_text(v.get("vendorProject"), 40),
                "product": clean_text(v.get("product"), 50),
                "name": clean_text(v.get("vulnerabilityName"), 90),
                "date_added": clean_text(v.get("dateAdded"), 20),
                "due_date": clean_text(v.get("dueDate"), 20),
                "url": f"https://nvd.nist.gov/vuln/detail/{cve}" if cve else "",
            }
        )
    return items, str(payload.get("catalogVersion", ""))


def parse_rss(xml_bytes: bytes, limit: int) -> list[dict]:
    root = ET.fromstring(xml_bytes)
    items: list[dict] = []

    # RSS 2.0
    for node in root.findall(".//channel/item")[:limit]:
        title = clean_text(node.findtext("title"), 120)
        link = (node.findtext("link") or "").strip()
        pub = format_pub_date(node.findtext("pubDate"))
        if title and link:
            items.append({"title": title, "url": link, "date": pub})

    if items:
        return items

    # Atom fallback
    ns = {"a": "http://www.w3.org/2005/Atom"}
    for entry in root.findall(".//a:entry", ns)[:limit]:
        title = clean_text(entry.findtext("a:title", namespaces=ns), 120)
        link_el = entry.find("a:link", ns)
        link = (link_el.attrib.get("href", "") if link_el is not None else "").strip()
        pub = format_pub_date(
            entry.findtext("a:published", namespaces=ns)
            or entry.findtext("a:updated", namespaces=ns)
        )
        if title and link:
            items.append({"title": title, "url": link, "date": pub})
    return items


def build_markdown(snapshot: dict, updated_baku: str) -> str:
    lines = [
        "# 🛡️ Daily Cybersecurity & Networking Digest",
        "",
        "Avtomatik yenilənən kibertəhlükəsizlik, **CISA KEV/CVE**, **Cisco PSIRT** və **Networking** xülasəsi (`09:00`, `15:00`, `21:00` Bakı vaxtı — GitHub Actions ilə).",
        "",
        f"> **Son yenilənmə:** `{updated_baku} (UTC+4)` · **CISA KEV versiyası:** `{snapshot['kev_version'] or 'N/A'}`",
        "",
        "## 🚨 CISA Known Exploited Vulnerabilities (Son 10)",
        "",
    ]

    if snapshot["cisa_kev"]:
        lines += [
            "| CVE | Vendor / Product | Təsvir | Əlavə olunub | Son tarix |",
            "| --- | --- | --- | --- | --- |",
        ]
        for v in snapshot["cisa_kev"]:
            cve_md = f"[{v['cve']}]({v['url']})" if v["url"] else v["cve"]
            lines.append(
                f"| {cve_md} | **{v['vendor']}** / {v['product']} | {v['name']} | {v['date_added']} | {v['due_date']} |"
            )
    else:
        lines.append("_Məlumat müvəqqəti əlçatan olmadı._")

    sections = [
        ("cisco", "🔒 Cisco Security Advisories (PSIRT)"),
        ("thn", "📰 The Hacker News"),
        ("bleeping", "💻 BleepingComputer"),
        ("darkreading", "🕵️ Dark Reading"),
        ("packetpushers", "🌐 Packet Pushers (Networking)"),
    ]
    for key, heading in sections:
        lines += ["", f"## {heading}", ""]
        entries = snapshot["feeds"].get(key, [])
        if entries:
            for e in entries:
                dt = f" `{e['date']}`" if e["date"] else ""
                lines.append(f"- [{e['title']}]({e['url']}){dt}")
        else:
            lines.append("_Bu mənbədən məlumat müvəqqəti alınmadı._")

    lines += [
        "",
        "---",
        "",
        "📂 Gündəlik arxiv: [`archive/`](./archive/) · ⚙️ Strukturlaşdırılmış data: [`data/latest.json`](./data/latest.json)",
        "",
        "_Bu repo [s3bu7i](https://github.com/s3bu7i) tərəfindən yalnız real ictimai təhlükəsizlik və şəbəkə mənbələri ilə gündə 3 dəfə yenilənir._",
        "",
    ]
    return "\n".join(lines)


def collect_item_ids(snapshot: dict) -> set[str]:
    ids = {v["cve"] for v in snapshot["cisa_kev"] if v.get("cve")}
    for entries in snapshot["feeds"].values():
        for e in entries:
            if e.get("url"):
                ids.add(e["url"])
    return ids


def main() -> int:
    ARCHIVE_DIR.mkdir(parents=True, exist_ok=True)
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    snapshot: dict = {"kev_version": "", "cisa_kev": [], "feeds": {}}
    errors: list[str] = []

    try:
        kev_items, kev_ver = fetch_cisa_kev(limit=10)
        snapshot["cisa_kev"] = kev_items
        snapshot["kev_version"] = kev_ver
    except Exception as exc:
        errors.append(f"CISA KEV: {exc}")

    for key, (label, url, limit) in RSS_FEEDS.items():
        try:
            raw = fetch_bytes(url)
            snapshot["feeds"][key] = parse_rss(raw, limit)
        except Exception as exc:
            snapshot["feeds"][key] = []
            errors.append(f"{label}: {exc}")

    if errors:
        print("Warnings during fetch:")
        for e in errors:
            print(f"  - {e}")

    # Load previous snapshot so partial failures never overwrite good data with empty lists
    prev_snapshot: dict = {}
    if LATEST_JSON.exists():
        try:
            prev_snapshot = json.loads(LATEST_JSON.read_text(encoding="utf-8"))
        except Exception:
            prev_snapshot = {}

    if not snapshot["cisa_kev"] and prev_snapshot.get("cisa_kev"):
        snapshot["cisa_kev"] = prev_snapshot["cisa_kev"]
        snapshot["kev_version"] = prev_snapshot.get("kev_version", "")
    for key in RSS_FEEDS:
        if not snapshot["feeds"].get(key) and prev_snapshot.get("feeds", {}).get(key):
            snapshot["feeds"][key] = prev_snapshot["feeds"][key]

    digest_hash = hashlib.sha256(
        json.dumps(snapshot, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()

    prev_state = {}
    if STATE_FILE.exists():
        try:
            prev_state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            prev_state = {}

    if prev_state.get("hash") == digest_hash and README_FILE.exists():
        print("No new items since last run — skipping commit.")
        return 0

    prev_ids = collect_item_ids(prev_snapshot) if prev_snapshot else set()
    cur_ids = collect_item_ids(snapshot)
    new_count = len(cur_ids - prev_ids)

    now_baku = datetime.now(BAKU_TZ)
    updated_str = now_baku.strftime("%Y-%m-%d %H:%M")
    date_str = now_baku.strftime("%Y-%m-%d")

    md = build_markdown(snapshot, updated_str)
    README_FILE.write_text(md, encoding="utf-8")
    (ARCHIVE_DIR / f"{date_str}.md").write_text(md, encoding="utf-8")

    latest_out = {"updated_baku": updated_str, "new_items": new_count, **snapshot}
    LATEST_JSON.write_text(json.dumps(latest_out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    STATE_FILE.write_text(
        json.dumps({"hash": digest_hash, "updated_baku": updated_str, "new_items": new_count}, indent=2) + "\n",
        encoding="utf-8",
    )

    msg = f"digest: {date_str} ({new_count} new items)" if prev_ids else f"digest: initial snapshot ({date_str})"
    print(f"Updated digest: {msg}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
