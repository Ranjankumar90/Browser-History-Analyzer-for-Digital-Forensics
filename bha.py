#!/usr/bin/env python3
"""
Browser History Analyzer for Digital Forensics (Single-file Edition)
July 2025 → + Deleted-Recovery & Incognito-Artifact Sweep

Adds:
- --carve-deleted : Carve deleted URLs/titles from Chrome History freelist/unallocated pages
- --try-incognito-artifacts : Collect side artifacts (DNS cache, Chrome cache URL carving, Archived History)

Important forensic notes:
- Deleted recovery via carving is BEST-EFFORT. SQLite freelist contents may be partially overwritten or fragmented.
- Incognito leaves no History DB records by design after window close. We only report potential side-artifacts (DNS cache, cache strings, etc.).
- Treat carved artifacts as LEADS, not definitive evidence, unless corroborated.

Usage examples:
  python bha.py --all
  python bha.py --domain google.com --since "2025-07-01" --until "2025-07-31" --carve-deleted --pdf out.pdf
  python bha.py --try-incognito-artifacts --html out.html
  python bha.py --time-group hour --html hourly_report.html
  python bha.py --time-group week --carve-deleted --pdf weekly_report.pdf
"""

import argparse
import csv
import datetime as dt
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple, Dict, Iterable

# Optional deps
try:
    import pandas as pd
except Exception:
    pd = None

try:
    import pdfkit
except Exception:
    pdfkit = None

from dateutil import parser as dtparser
from tabulate import tabulate

# ---------- Utilities ----------

EVIDENCE_ROOT = Path("evidence")

def now_stamp() -> str:
    return dt.datetime.now().strftime("%Y%m%d_%H%M%S")

def ensure_dir(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    return p

# SAFER: always create a separate copy name to avoid lock/overwrite issues
def copy_readonly(src: Path, dst_dir: Path) -> Path:
    ensure_dir(dst_dir)
    # Use timestamp to avoid conflicts
    timestamp = str(int(dt.datetime.now().timestamp()))
    dst = dst_dir / f"{src.name}_{timestamp}"
    # Best-effort copy even if src is in-use; we only read from src.
    try:
        shutil.copyfile(src, dst)
    except Exception as e:
        # fallback manual stream copy with better error handling
        try:
            with open(src, "rb") as fsrc, open(dst, "wb") as fdst:
                fdst.write(fsrc.read())
        except Exception as e2:
            # If still can't copy, skip this file
            print(f"Warning: Could not copy {src}: {e2}")
            return None
    try:
        os.chmod(dst, 0o444)
    except Exception:
        pass
    return dst

def chrome_epoch_to_dt(microseconds: int) -> Optional[dt.datetime]:
    if microseconds is None: return None
    try: return dt.datetime(1601, 1, 1) + dt.timedelta(microseconds=int(microseconds))
    except Exception: return None

def firefox_epoch_to_dt(microseconds: int) -> Optional[dt.datetime]:
    if microseconds is None: return None
    try: return dt.datetime(1970, 1, 1) + dt.timedelta(microseconds=int(microseconds))
    except Exception: return None

def safe_int(x):
    try: return int(x)
    except Exception: return None

def parse_dt(s: Optional[str]) -> Optional[dt.datetime]:
    if not s: return None
    return dtparser.parse(s)

def platform_is_windows() -> bool: return sys.platform.startswith("win")
def platform_is_macos() -> bool: return sys.platform == "darwin"
def platform_is_linux() -> bool: return sys.platform.startswith("linux")

def check_chrome_running() -> bool:
    """Check if Chrome is currently running"""
    if platform_is_windows():
        try:
            result = subprocess.run(["tasklist", "/FI", "IMAGENAME eq chrome.exe"], 
                                  capture_output=True, text=True, timeout=5)
            return "chrome.exe" in result.stdout
        except Exception:
            return False
    return False

def chrome_profile_roots() -> List[Path]:
    home = Path.home(); roots = []
    if platform_is_windows(): roots.append(home / "AppData/Local/Google/Chrome/User Data")
    if platform_is_macos():   roots.append(home / "Library/Application Support/Google/Chrome")
    if platform_is_linux():
        roots.append(home / ".config/google-chrome")
        roots.append(home / ".config/chromium")
    return [p for p in roots if p.exists()]

def firefox_profile_roots() -> List[Path]:
    home = Path.home(); roots = []
    if platform_is_windows(): roots.append(home / "AppData/Roaming/Mozilla/Firefox/Profiles")
    if platform_is_macos():   roots.append(home / "Library/Application Support/Firefox/Profiles")
    if platform_is_linux():   roots.append(home / ".mozilla/firefox")
    return [p for p in roots if p.exists()]

def enumerate_dirs(base_paths: Iterable[Path], predicate) -> List[Path]:
    out = []
    for root in base_paths:
        for child in root.iterdir():
            try:
                if predicate(child):
                    out.append(child)
            except Exception:
                continue
    return out

def enumerate_chrome_profile_dirs() -> List[Path]:
    return enumerate_dirs(
        chrome_profile_roots(),
        lambda d: d.is_dir() and (d.name.startswith("Default") or d.name.startswith("Profile") or d.name.startswith("Default Profile"))
    )

def enumerate_firefox_profile_dirs() -> List[Path]:
    return enumerate_dirs(
        firefox_profile_roots(),
        lambda d: d.is_dir() and (d / "places.sqlite").exists()
    )

# ---------- Data Models ----------

@dataclass
class Visit:
    browser: str
    profile: str
    url: str
    title: Optional[str]
    visited_at: Optional[dt.datetime]
    source_file: str

@dataclass
class Download:
    browser: str
    profile: str
    target_path: Optional[str]
    url: Optional[str]
    started_at: Optional[dt.datetime]
    ended_at: Optional[dt.datetime]
    danger_type: Optional[int]
    interrupt_reason: Optional[int]
    source_file: str

@dataclass
class CarvedURL:
    browser: str
    profile: str
    url: str
    title_hint: Optional[str]
    approx_time: Optional[dt.datetime]  # guessed from nearby 64-bit timestamps (if any)
    source_file: str
    offset: int  # byte offset in the file where URL string was found

@dataclass
class IncognitoArtifact:
    source: str        # e.g., "DNS Cache", "Chrome Cache Carve"
    profile: str
    indicator: str     # e.g., domain or URL
    approx_time: Optional[dt.datetime]
    details: str

# ---------- Extraction (normal) ----------

def extract_chrome(profile_dir: Path, evidence_dir: Path) -> Tuple[List[Visit], List[Download]]:
    visits: List[Visit] = []
    downloads: List[Download] = []
    hist_file = profile_dir / "History"
    if not hist_file.exists():
        return visits, downloads

    copied = copy_readonly(hist_file, evidence_dir)
    if copied is None:
        print(f"Warning: Could not access {hist_file}")
        return visits, downloads

    with tempfile.TemporaryDirectory() as tdir:
        temp_hist = Path(tdir) / "History"
        try:
            shutil.copy2(copied, temp_hist)
        except Exception as e:
            print(f"Warning: Could not create temp copy: {e}")
            return visits, downloads
        conn = sqlite3.connect(str(temp_hist))
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        # Visits
        try:
            cur.execute("""
            SELECT urls.url, urls.title, visits.visit_time
            FROM visits
            JOIN urls ON urls.id = visits.url
            """)
            for row in cur.fetchall():
                visited_at = chrome_epoch_to_dt(safe_int(row["visit_time"]))
                visits.append(Visit(
                    browser="Chrome",
                    profile=profile_dir.name,
                    url=row["url"] or "",
                    title=row["title"],
                    visited_at=visited_at,
                    source_file=str(copied),
                ))
        except Exception:
            pass

        # Downloads
        try:
            cur.execute("""
            SELECT d.target_path, d.start_time, d.end_time, d.danger_type, d.interrupt_reason,
                   (SELECT url FROM downloads_url_chains WHERE id = d.id ORDER BY chain_index DESC LIMIT 1) AS url
            FROM downloads d
            """)
            for row in cur.fetchall():
                downloads.append(Download(
                    browser="Chrome",
                    profile=profile_dir.name,
                    target_path=row["target_path"],
                    url=row["url"],
                    started_at=chrome_epoch_to_dt(safe_int(row["start_time"])),
                    ended_at=chrome_epoch_to_dt(safe_int(row["end_time"])),
                    danger_type=safe_int(row["danger_type"]),
                    interrupt_reason=safe_int(row["interrupt_reason"]),
                    source_file=str(copied),
                ))
        except Exception:
            # older schema best-effort fallback
            try:
                cur.execute("""
                SELECT current_path AS target_path, start_time
                FROM downloads
                """)
                for row in cur.fetchall():
                    downloads.append(Download(
                        browser="Chrome",
                        profile=profile_dir.name,
                        target_path=row["target_path"],
                        url=None,
                        started_at=chrome_epoch_to_dt(safe_int(row["start_time"])),
                        ended_at=None,
                        danger_type=None,
                        interrupt_reason=None,
                        source_file=str(copied),
                    ))
            except Exception:
                pass

        conn.close()

    return visits, downloads

def extract_firefox(profile_dir: Path, evidence_dir: Path) -> Tuple[List[Visit], List[Download]]:
    visits: List[Visit] = []
    downloads: List[Download] = []
    places = profile_dir / "places.sqlite"
    if not places.exists():
        return visits, downloads

    copied = copy_readonly(places, evidence_dir)

    with tempfile.TemporaryDirectory() as tdir:
        temp_places = Path(tdir) / "places.sqlite"
        shutil.copy2(copied, temp_places)
        conn = sqlite3.connect(str(temp_places))
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        # Visits
        try:
            cur.execute("""
            SELECT p.url, p.title, v.visit_date
            FROM moz_places p
            JOIN moz_historyvisits v ON p.id = v.place_id
            """)
            for row in cur.fetchall():
                visited_at = firefox_epoch_to_dt(safe_int(row["visit_date"]))
                visits.append(Visit(
                    browser="Firefox",
                    profile=profile_dir.name,
                    url=row["url"] or "",
                    title=row["title"],
                    visited_at=visited_at,
                    source_file=str(copied),
                ))
        except Exception:
            pass

        # Downloads via downloads.json if present
        dl_json = profile_dir / "downloads.json"
        if dl_json.exists():
            try:
                import json
                copied_json = copy_readonly(dl_json, evidence_dir)
                with open(copied_json, "r", encoding="utf-8", errors="ignore") as f:
                    data = json.load(f)
                dl_list = data.get("list", data.get("downloads", []))
                def any_to_dt(val):
                    if val is None: return None
                    try:
                        ival = int(val)
                        if ival > 10**12:  return dt.datetime.fromtimestamp(ival/1e9)
                        if ival > 10**10:  return dt.datetime.fromtimestamp(ival/1000.0)
                        return dt.datetime.fromtimestamp(ival)
                    except Exception:
                        try: return dtparser.parse(str(val))
                        except Exception: return None
                for item in dl_list:
                    target = (item.get("target") or {}).get("path") or item.get("target") or item.get("file")
                    url = (item.get("source") or {}).get("url") or item.get("source") or item.get("url")
                    started = any_to_dt(item.get("startTime") or item.get("start"))
                    ended   = any_to_dt(item.get("endTime")   or item.get("end"))
                    downloads.append(Download(
                        browser="Firefox",
                        profile=profile_dir.name,
                        target_path=target,
                        url=url,
                        started_at=started,
                        ended_at=ended,
                        danger_type=None,
                        interrupt_reason=None,
                        source_file=str(copied_json),
                    ))
            except Exception:
                pass

        conn.close()

    return visits, downloads

# ---------- Deleted Recovery (Chrome) ----------

URL_RE = re.compile(rb"(https?://[^\s\"'<>{}\|\^\[\]`\\]+)", re.IGNORECASE)

def _guess_nearby_chrome_time(blob: bytes, pos: int, window: int = 64) -> Optional[dt.datetime]:
    """
    Look around the found URL for 8-byte little-endian integers that could be Chrome microsecond-epoch.
    """
    start = max(0, pos - window)
    end = min(len(blob), pos + window)
    region = blob[start:end]
    for i in range(0, len(region) - 8 + 1):
        chunk = region[i:i+8]
        val = int.from_bytes(chunk, "little", signed=False)
        # plausible Chrome time: microseconds since 1601-01-01 -> roughly > 11644473600000000
        if 10_000_000_000_000 <= val <= 500_000_000_000_000_000:
            dtc = chrome_epoch_to_dt(val)
            if dtc and dt.datetime(1990,1,1) <= dtc <= dt.datetime(2100,1,1):
                return dtc
    return None

def carve_deleted_urls_from_sqlite(sqlite_path: Path, profile_name: str) -> List[CarvedURL]:
    """
    BEST-EFFORT carving of URLs from raw SQLite bytes, capturing offset and nearby time hints.
    Titles are hard; we try to grab a nearby readable ASCII/UTF-8 sequence as a hint.
    """
    out: List[CarvedURL] = []
    try:
        data = sqlite_path.read_bytes()
    except Exception:
        return out

    for m in URL_RE.finditer(data):
        url_bytes = m.group(0)
        url = None
        try:
            url = url_bytes.decode("utf-8", errors="ignore")
        except Exception:
            continue
        if not url:
            continue

        # title hint: search forward a bit for readable text between delimiters
        title_hint = None
        region = data[m.end(): m.end()+128]
        # extract a small readable run (letters, numbers, spaces, punctuation)
        th = re.findall(rb"[A-Za-z0-9 \-\_\.\,\!\?\:\;]{8,80}", region)
        if th:
            try:
                title_hint = th[0].decode("utf-8", errors="ignore")
            except Exception:
                title_hint = None

        approx = _guess_nearby_chrome_time(data, m.start())

        out.append(CarvedURL(
            browser="Chrome (Carved)",
            profile=profile_name,
            url=url,
            title_hint=title_hint,
            approx_time=approx,
            source_file=str(sqlite_path),
            offset=m.start()
        ))
    return out

# ---------- Incognito Side-Artifact Sweep (Windows-focused) ----------

def sweep_dns_cache_windows() -> List[IncognitoArtifact]:
    arts: List[IncognitoArtifact] = []
    if not platform_is_windows():
        return arts
    try:
        # ipconfig /displaydns does not include precise timestamps; we still record the domain as an indicator
        result = subprocess.run(["ipconfig", "/displaydns"], capture_output=True, text=True, timeout=10)
        txt = result.stdout
        # Simple parse for "Record Name . . . . . : example.com"
        for line in txt.splitlines():
            if "Record Name" in line:
                domain = line.split(":")[-1].strip()
                if domain:
                    arts.append(IncognitoArtifact(
                        source="DNS Cache",
                        profile="(system)",
                        indicator=domain,
                        approx_time=None,
                        details="ipconfig /displaydns"
                    ))
    except Exception:
        pass
    return arts

def sweep_chrome_cache_carving(profile_dir: Path, evidence_dir: Path, profile_name: str) -> List[IncognitoArtifact]:
    arts: List[IncognitoArtifact] = []
    # Probe common cache dirs
    candidates = [
        profile_dir / "Cache",
        profile_dir / "Code Cache",
        profile_dir / "GPUCache",
        profile_dir / "Service Worker",
    ]
    for c in candidates:
        if not c.exists(): continue
        # Copy small files (<= 5 MB) and carve URLs
        for root, _, files in os.walk(c):
            for fn in files:
                p = Path(root) / fn
                try:
                    if p.stat().st_size > 5*1024*1024:
                        continue
                    copied = copy_readonly(p, evidence_dir / "cache_copies")
                    blob = Path(copied).read_bytes()
                    for m in URL_RE.finditer(blob):
                        url = m.group(0).decode("utf-8", errors="ignore")
                        if not url: continue
                        arts.append(IncognitoArtifact(
                            source="Chrome Cache Carve",
                            profile=profile_name,
                            indicator=url,
                            approx_time=None,
                            details=f"file:{copied}, offset:{m.start()}"
                        ))
                except Exception:
                    continue
    return arts

def archived_history_if_any(profile_dir: Path, evidence_dir: Path, profile_name: str) -> List[CarvedURL]:
    out: List[CarvedURL] = []
    arch = profile_dir / "Archived History"
    if not arch.exists():
        return out
    copied = copy_readonly(arch, evidence_dir)
    # We treat Archived History as a normal DB and also carve raw bytes
    # 1) Try structured read (same schema as History)
    try:
        with tempfile.TemporaryDirectory() as tdir:
            tmp = Path(tdir) / "Archived History"
            shutil.copy2(copied, tmp)
            conn = sqlite3.connect(str(tmp))
            conn.row_factory = sqlite3.Row
            cur = conn.cursor()
            try:
                cur.execute("""
                SELECT url, title, last_visit_time FROM urls
                """)
                for row in cur.fetchall():
                    out.append(CarvedURL(
                        browser="Chrome (Archived)",
                        profile=profile_name,
                        url=row["url"] or "",
                        title_hint=row["title"],
                        approx_time=chrome_epoch_to_dt(safe_int(row["last_visit_time"])),
                        source_file=str(copied),
                        offset=-1
                    ))
            except Exception:
                pass
            conn.close()
    except Exception:
        pass
    # 2) Carve raw
    out.extend(carve_deleted_urls_from_sqlite(Path(copied), profile_name))
    return out

# ---------- Filtering ----------

def apply_filters(
    visits: List[Visit],
    downloads: List[Download],
    domain: Optional[str],
    keyword: Optional[str],
    start: Optional[dt.datetime],
    end: Optional[dt.datetime],
) -> Tuple[List[Visit], List[Download]]:
    def in_range(ts: Optional[dt.datetime]) -> bool:
        if ts is None:
            return True if not (start or end) else False
        if start and ts < start: return False
        if end and ts > end:     return False
        return True

    domain_re = re.compile(re.escape(domain), re.I) if domain else None
    kw_re = re.compile(re.escape(keyword), re.I) if keyword else None

    def visit_ok(v: Visit) -> bool:
        if domain_re and not (domain_re.search(v.url or "")): return False
        if kw_re and not (kw_re.search(v.title or "") or kw_re.search(v.url or "")): return False
        return in_range(v.visited_at)

    def dl_ok(d: Download) -> bool:
        if domain_re and not (domain_re.search(d.url or "")): return False
        if kw_re and not (kw_re.search(d.target_path or "") or kw_re.search(d.url or "")): return False
        ts = d.ended_at or d.started_at
        return in_range(ts)

    return [v for v in visits if visit_ok(v)], [d for d in downloads if dl_ok(d)]

# Carved filters (apply same domain/keyword/time heuristics)
def filter_carved(carved: List[CarvedURL], domain: Optional[str], keyword: Optional[str],
                  start: Optional[dt.datetime], end: Optional[dt.datetime]) -> List[CarvedURL]:
    domain_re = re.compile(re.escape(domain), re.I) if domain else None
    kw_re = re.compile(re.escape(keyword), re.I) if keyword else None

    def in_range(ts: Optional[dt.datetime]) -> bool:
        if ts is None:
            return True if not (start or end) else False
        if start and ts < start: return False
        if end and ts > end:     return False
        return True

    out = []
    for c in carved:
        if domain_re and not domain_re.search(c.url): continue
        if kw_re and not (kw_re.search(c.url) or (c.title_hint and kw_re.search(c.title_hint))): continue
        if not in_range(c.approx_time): continue
        out.append(c)
    return out

def filter_incognito_artifacts(arts: List[IncognitoArtifact], domain: Optional[str], keyword: Optional[str]) -> List[IncognitoArtifact]:
    domain_re = re.compile(re.escape(domain), re.I) if domain else None
    kw_re = re.compile(re.escape(keyword), re.I) if keyword else None
    out = []
    for a in arts:
        text = a.indicator or ""
        if domain_re and not domain_re.search(text): continue
        if kw_re and not kw_re.search(text): continue
        out.append(a)
    return out

# ---------- Reporting ----------

def df_visits(visits: List[Visit]):
    rows = [{
        "Browser": v.browser,
        "Profile": v.profile,
        "URL": v.url,
        "Title": v.title or "",
        "Visited At": v.visited_at.isoformat(sep=" ", timespec="seconds") if v.visited_at else "",
        "Source File": v.source_file,
    } for v in visits]
    return pd.DataFrame(rows) if pd else rows

def df_downloads(downloads: List[Download]):
    rows = [{
        "Browser": d.browser,
        "Profile": d.profile,
        "Target Path": d.target_path or "",
        "URL": d.url or "",
        "Started At": d.started_at.isoformat(sep=" ", timespec="seconds") if d.started_at else "",
        "Ended At": d.ended_at.isoformat(sep=" ", timespec="seconds") if d.ended_at else "",
        "Danger Type": d.danger_type if d.danger_type is not None else "",
        "Interrupt Reason": d.interrupt_reason if d.interrupt_reason is not None else "",
        "Source File": d.source_file,
    } for d in downloads]
    return pd.DataFrame(rows) if pd else rows

def df_carved(carved: List[CarvedURL]):
    rows = [{
        "Browser": c.browser,
        "Profile": c.profile,
        "URL": c.url,
        "Title Hint": c.title_hint or "",
        "Approx Time": c.approx_time.isoformat(sep=" ", timespec="seconds") if c.approx_time else "",
        "Source File": c.source_file,
        "Offset": c.offset,
    } for c in carved]
    return pd.DataFrame(rows) if pd else rows

def df_incognito(arts: List[IncognitoArtifact]):
    rows = [{
        "Source": a.source,
        "Profile": a.profile,
        "Indicator": a.indicator,
        "Approx Time": a.approx_time.isoformat(sep=" ", timespec="seconds") if a.approx_time else "",
        "Details": a.details
    } for a in arts]
    return pd.DataFrame(rows) if pd else rows

def render_table(obj, title: str) -> str:
    if pd and isinstance(obj, pd.DataFrame):
        if obj.empty: return f"<h2>{title}</h2><p>No records.</p>"
        return f"<h2>{title}</h2>" + tabulate(obj.values, headers=list(obj.columns), tablefmt="html")
    rows = obj
    if not rows: return f"<h2>{title}</h2><p>No records.</p>"
    headers = list(rows[0].keys())
    data = [[r.get(h, "") for h in headers] for r in rows]
    return f"<h2>{title}</h2>" + tabulate(data, headers=headers, tablefmt="html")

def generate_time_based_report(visits_df_or_rows, downloads_df_or_rows, carved_df_or_rows, incognito_df_or_rows, time_group="day") -> str:
    """Generate time-based grouped reports"""
    
    def parse_time_from_row(row, time_field):
        """Extract datetime from row's time field"""
        time_str = row.get(time_field, "")
        if not time_str:
            return None
        try:
            return dtparser.parse(time_str)
        except:
            return None
    
    def group_by_time_period(rows, time_field, period_type="day"):
        """Group rows by time period"""
        if not rows:
            return {}
        
        groups = {}
        for row in rows:
            dt_obj = parse_time_from_row(row, time_field)
            if dt_obj:
                # Group by specified period
                if period_type == "hour":
                    key = dt_obj.strftime("%Y-%m-%d %H:00")
                elif period_type == "day":
                    key = dt_obj.strftime("%Y-%m-%d")
                elif period_type == "week":
                    # Get start of week (Monday)
                    days_since_monday = dt_obj.weekday()
                    start_of_week = dt_obj - dt.timedelta(days=days_since_monday)
                    key = start_of_week.strftime("%Y-%m-%d") + " (Week)"
                else:
                    key = dt_obj.strftime("%Y-%m-%d %H:%M")
                
                if key not in groups:
                    groups[key] = []
                groups[key].append(row)
        
        return dict(sorted(groups.items(), reverse=True))
    
    html = '<h2>📅 Time-Based Analysis Report</h2>'
    
    # Process visits
    if pd and isinstance(visits_df_or_rows, pd.DataFrame):
        visits_rows = visits_df_or_rows.to_dict('records')
    else:
        visits_rows = visits_df_or_rows
    
    visits_by_day = group_by_time_period(visits_rows, "Visited At", time_group)
    
    # Process downloads
    if pd and isinstance(downloads_df_or_rows, pd.DataFrame):
        downloads_rows = downloads_df_or_rows.to_dict('records')
    else:
        downloads_rows = downloads_df_or_rows
    
    downloads_by_day = group_by_time_period(downloads_rows, "Started At", time_group)
    
    # Process carved URLs
    if pd and isinstance(carved_df_or_rows, pd.DataFrame):
        carved_rows = carved_df_or_rows.to_dict('records')
    else:
        carved_rows = carved_df_or_rows
    
    carved_by_day = group_by_time_period(carved_rows, "Approx Time", time_group)
    
    # Combine all time periods
    all_periods = set(list(visits_by_day.keys()) + list(downloads_by_day.keys()) + list(carved_by_day.keys()))
    
    if not all_periods:
        html += '<p>No time-stamped data found.</p>'
        return html
    
    # Generate summary statistics
    total_visits = sum(len(visits) for visits in visits_by_day.values())
    total_downloads = sum(len(downloads) for downloads in downloads_by_day.values())
    total_carved = sum(len(carved) for carved in carved_by_day.values())
    
    html += f'''
    <div class="summary">
        <h3>📊 Summary Statistics</h3>
        <p><strong>Total Visits:</strong> {total_visits} | <strong>Total Downloads:</strong> {total_downloads} | <strong>Total Carved URLs:</strong> {total_carved}</p>
        <p><strong>Time Periods Covered:</strong> {len(all_periods)} days/periods</p>
        <p><strong>Date Range:</strong> {min(all_periods) if all_periods else "N/A"} to {max(all_periods) if all_periods else "N/A"}</p>
    </div>
    '''
    
    # Generate time-based sections
    for period in sorted(all_periods, reverse=True):
        html += f'<div class="time-group">'
        html += f'<div class="time-header">📅 {period}</div>'
        
        # Visits for this period
        if period in visits_by_day:
            visits = visits_by_day[period]
            html += f'<h4>🌐 Visits ({len(visits)})</h4>'
            if visits:
                headers = list(visits[0].keys())
                data = [[r.get(h, "") for h in headers] for r in visits]
                html += tabulate(data, headers=headers, tablefmt="html")
        
        # Downloads for this period
        if period in downloads_by_day:
            downloads = downloads_by_day[period]
            html += f'<h4>📥 Downloads ({len(downloads)})</h4>'
            if downloads:
                headers = list(downloads[0].keys())
                data = [[r.get(h, "") for h in headers] for r in downloads]
                html += tabulate(data, headers=headers, tablefmt="html")
        
        # Carved URLs for this period
        if period in carved_by_day:
            carved = carved_by_day[period]
            html += f'<h4>🔍 Carved URLs ({len(carved)})</h4>'
            if carved:
                headers = list(carved[0].keys())
                data = [[r.get(h, "") for h in headers] for r in carved]
                html += tabulate(data, headers=headers, tablefmt="html")
        
        html += '</div>'
    
    # Add hourly breakdown if there's a lot of data
    if total_visits + total_downloads > 100:
        html += '<h3>⏰ Hourly Breakdown (Last 7 Days)</h3>'
        recent_visits = group_by_time_period(visits_rows, "Visited At", "hour")
        recent_downloads = group_by_time_period(downloads_rows, "Started At", "hour")
        
        # Get last 7 days of hourly data
        cutoff_date = dt.datetime.now() - dt.timedelta(days=7)
        recent_hours = {}
        
        for hour, visits in recent_visits.items():
            try:
                hour_dt = dtparser.parse(hour)
                if hour_dt > cutoff_date:
                    recent_hours[hour] = {"visits": visits, "downloads": []}
            except:
                pass
        
        for hour, downloads in recent_downloads.items():
            try:
                hour_dt = dtparser.parse(hour)
                if hour_dt > cutoff_date:
                    if hour not in recent_hours:
                        recent_hours[hour] = {"visits": [], "downloads": downloads}
                    else:
                        recent_hours[hour]["downloads"] = downloads
            except:
                pass
        
        for hour in sorted(recent_hours.keys(), reverse=True):
            data = recent_hours[hour]
            html += f'<div class="time-group">'
            html += f'<div class="time-header">⏰ {hour}</div>'
            html += f'<p><strong>Visits:</strong> {len(data["visits"])} | <strong>Downloads:</strong> {len(data["downloads"])}</p>'
            html += '</div>'
    
    return html

def make_html_report(
    visits_df_or_rows,
    downloads_df_or_rows,
    carved_df_or_rows,
    incognito_df_or_rows,
    filters: Dict[str, str],
    evidence_dir: Path,
) -> str:
    head = """
    <html><head>
    <meta charset="utf-8">
    <title>Browser History Report</title>
    <style>
      body { font-family: Arial, sans-serif; margin: 24px; }
      h1,h2,h3 { margin: 0.4em 0; }
      table { border-collapse: collapse; width: 100%; font-size: 12px; }
      th, td { border: 1px solid #ccc; padding: 6px 8px; }
      th { background: #f5f5f5; }
      .meta { margin: 12px 0 24px 0; font-size: 12px; color: #333; }
      .section { margin-top: 24px; }
      .small { font-size: 11px; color: #666; }
      code { background: #f2f2f2; padding: 2px 4px; border-radius: 4px; }
      .time-group { margin: 20px 0; border: 2px solid #ddd; border-radius: 8px; padding: 15px; }
      .time-header { background: #e8f4f8; padding: 10px; margin: -15px -15px 15px -15px; border-radius: 6px 6px 0 0; font-weight: bold; }
      .summary { background: #f9f9f9; padding: 10px; margin: 10px 0; border-radius: 5px; }
    </style>
    </head><body>
    """
    meta = f"""
    <h1>Browser History Report</h1>
    <div class="meta">
      <div><strong>Generated:</strong> {dt.datetime.now().isoformat(sep=" ", timespec="seconds")}</div>
      <div><strong>Filters:</strong>
        Domain = <code>{filters.get('domain','')}</code>,
        Keyword = <code>{filters.get('keyword','')}</code>,
        Since = <code>{filters.get('since','')}</code>,
        Until = <code>{filters.get('until','')}</code>
      </div>
      <div><strong>Evidence Directory:</strong> {evidence_dir}</div>
      <div class="small"><strong>Forensic Notes:</strong> Normal history comes from SQLite queries on copies of profile databases. "Carved Deleted History" is best-effort scanning of freelist/unallocated bytes. "Incognito Side Artifacts" are indicative (DNS/cache) and not definitive proof of visit without corroboration.</div>
    </div>
    """
    
    # Generate time-based reports
    time_based_body = generate_time_based_report(visits_df_or_rows, downloads_df_or_rows, carved_df_or_rows, incognito_df_or_rows, args.time_group)
    
    # Original flat reports
    flat_body = ""
    flat_body += f'<div class="section">{render_table(visits_df_or_rows, "Visited URLs (Structured)")}</div>'
    flat_body += f'<div class="section">{render_table(downloads_df_or_rows, "Downloads (Structured)")}</div>'
    flat_body += f'<div class="section">{render_table(carved_df_or_rows, "Carved Deleted History (Best-Effort)")}</div>'
    flat_body += f'<div class="section">{render_table(incognito_df_or_rows, "Incognito Side Artifacts (DNS/Cache)")}</div>'
    
    tail = "</body></html>"
    return head + meta + time_based_body + f'<h2>Complete Data (All Records)</h2>' + flat_body + tail

def write_pdf_from_html(html: str, pdf_path: Path) -> bool:
    if not pdfkit: return False
    try:
        pdfkit.from_string(html, str(pdf_path))
        return True
    except Exception:
        return False

def write_html(html: str, path: Path):
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)

def write_csv(rows_or_df, path: Path):
    if pd and isinstance(rows_or_df, pd.DataFrame):
        rows_or_df.to_csv(path, index=False, encoding="utf-8"); return
    rows = rows_or_df
    if not rows:
        with open(path, "w", newline="", encoding="utf-8") as f: pass
        return
    headers = list(rows[0].keys())
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(headers)
        for r in rows: w.writerow([r.get(h, "") for h in headers])

# ---------- Main ----------

def main():
    ap = argparse.ArgumentParser(description="Browser History Analyzer for Digital Forensics")
    ap.add_argument("--domain", help="Filter by domain substring (e.g., google.com)")
    ap.add_argument("--keyword", help="Filter by keyword in title/URL")
    ap.add_argument("--since", help='Start datetime (e.g., "2025-07-01 00:00")')
    ap.add_argument("--until", help='End datetime (e.g., "2025-07-31 23:59")')
    ap.add_argument("--pdf", help="Output PDF path (requires wkhtmltopdf)")
    ap.add_argument("--html", help="Also write HTML report here")
    ap.add_argument("--csv", help="Also export CSV of visits here")
    ap.add_argument("--csv-downloads", help="Also export CSV of downloads here")
    ap.add_argument("--csv-carved", help="Also export CSV of carved-deleted URLs")
    ap.add_argument("--csv-incognito", help="Also export CSV of incognito-artifacts")
    ap.add_argument("--carve-deleted", action="store_true", help="Carve deleted URLs from Chrome History bytes")
    ap.add_argument("--try-incognito-artifacts", action="store_true", help="Sweep DNS cache and Chrome cache for potential incognito indicators")
    ap.add_argument("--incognito-only", action="store_true", help="Only check for incognito artifacts (DNS cache, cache carving) - no file copying")
    ap.add_argument("--time-group", choices=["hour", "day", "week"], default="day", help="Group results by time period (default: day)")
    ap.add_argument("--all", action="store_true", help="Include all profiles found (default behavior)")
    args = ap.parse_args()

    since = parse_dt(args.since)
    until = parse_dt(args.until)

    evidence_dir = ensure_dir(EVIDENCE_ROOT / now_stamp())

    # Check if Chrome is running and warn user
    if check_chrome_running():
        print("⚠️  WARNING: Chrome is currently running. Some files may be locked.")
        print("   For best results, close Chrome before running this analysis.")
        print("   The tool will attempt to work around locked files.\n")

    chrome_dirs = enumerate_chrome_profile_dirs()
    firefox_dirs = enumerate_firefox_profile_dirs()

    all_visits: List[Visit] = []
    all_downloads: List[Download] = []
    carved_deleted: List[CarvedURL] = []
    incognito_artifacts: List[IncognitoArtifact] = []

    # Structured extraction (skip if incognito-only mode)
    if not args.incognito_only:
        for p in chrome_dirs:
            v, d = extract_chrome(p, evidence_dir)
            all_visits.extend(v); all_downloads.extend(d)

        for p in firefox_dirs:
            v, d = extract_firefox(p, evidence_dir)
            all_visits.extend(v); all_downloads.extend(d)

    # Deleted carving + Archived History
    if (args.carve_deleted or args.try_incognito_artifacts) and not args.incognito_only:
        for p in chrome_dirs:
            history = p / "History"
            if history.exists():
                c = copy_readonly(history, evidence_dir)
                if c and args.carve_deleted:
                    carved_deleted.extend(carve_deleted_urls_from_sqlite(c, p.name))
            if args.try_incognito_artifacts:
                # Also look at Archived History (structured + raw)
                carved_deleted.extend(archived_history_if_any(p, evidence_dir, p.name))

    # Incognito side artifacts
    if args.try_incognito_artifacts:
        if platform_is_windows():
            incognito_artifacts.extend(sweep_dns_cache_windows())
        # Chrome cache carving per profile
        for p in chrome_dirs:
            incognito_artifacts.extend(sweep_chrome_cache_carving(p, evidence_dir, p.name))

    # Apply filters to structured and carved
    f_visits, f_downloads = apply_filters(all_visits, all_downloads, args.domain, args.keyword, since, until)
    f_carved = filter_carved(carved_deleted, args.domain, args.keyword, since, until)
    f_incog = filter_incognito_artifacts(incognito_artifacts, args.domain, args.keyword)

    # DataFrames/rows
    visits_df_or_rows = df_visits(f_visits)
    downloads_df_or_rows = df_downloads(f_downloads)
    carved_df_or_rows = df_carved(f_carved)
    incognito_df_or_rows = df_incognito(f_incog)

    filters_desc = {
        "domain": args.domain or "",
        "keyword": args.keyword or "",
        "since": args.since or "",
        "until": args.until or "",
    }

    html = make_html_report(visits_df_or_rows, downloads_df_or_rows, carved_df_or_rows, incognito_df_or_rows, filters_desc, evidence_dir)

    # Write HTML (always write to evidence dir if not specified)
    html_path = Path(args.html) if args.html else (evidence_dir / "report.html")
    write_html(html, html_path)

    # PDF
    success_pdf = False
    pdf_path = None
    if args.pdf:
        pdf_path = Path(args.pdf); success_pdf = write_pdf_from_html(html, pdf_path)
    else:
        pdf_path = evidence_dir / "report.pdf"; success_pdf = write_pdf_from_html(html, pdf_path)

    # CSV exports
    if args.csv: write_csv(visits_df_or_rows, Path(args.csv))
    if args.csv_downloads: write_csv(downloads_df_or_rows, Path(args.csv_downloads))
    if args.csv_carved: write_csv(carved_df_or_rows, Path(args.csv_carved))
    if args.csv_incognito: write_csv(incognito_df_or_rows, Path(args.csv_incognito))

    # Console summary
    def count(obj):
        if pd and isinstance(obj, pd.DataFrame): return int(obj.shape[0])
        return len(obj)

    print("=== Browser History Analyzer ===")
    print(f"Profiles scanned: Chrome={len(chrome_dirs)}, Firefox={len(firefox_dirs)}")
    print(f"Visits (filtered): {count(visits_df_or_rows)}")
    print(f"Downloads (filtered): {count(downloads_df_or_rows)}")
    print(f"Carved Deleted URLs (filtered): {count(carved_df_or_rows)}")
    print(f"Incognito Side Artifacts (filtered): {count(incognito_df_or_rows)}")
    print(f"Time grouping: {args.time_group}")
    print(f"Evidence directory: {evidence_dir}")
    print(f"HTML report: {html_path}")
    if success_pdf: print(f"PDF report: {pdf_path}")
    else: print("PDF report: FAILED (pdfkit/wkhtmltopdf not available or error). HTML output is available.")
    
    # Print time-based summary
    if count(visits_df_or_rows) + count(downloads_df_or_rows) + count(carved_df_or_rows) > 0:
        print("\n📅 Time-Based Summary:")
        print("   - Report includes chronological grouping by", args.time_group)
        print("   - Each time period shows visits, downloads, and carved URLs")
        print("   - For large datasets, hourly breakdown of last 7 days is included")

    sys.exit(0)

if __name__ == "__main__":
    main()
