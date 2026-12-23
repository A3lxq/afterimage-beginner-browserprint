#!/usr/bin/env python3
"""
Generates browser_profile.zip -- a real Chrome-schema SQLite "History"
database and a real Chrome-schema SQLite "Cookies" database -- for
afterimage-beginner-browserprint.

Both files are built with Python's stdlib sqlite3 module using the
exact table layouts real Chrome/Chromium ships (same column names and
types used by actual forensic tools like Hindsight/SQLite Browser),
so they are genuine, directly-queryable SQLite databases -- not a
simulation of one.

Ten genuine forensic artifacts, matching the 10 scoring flags:
  1  a visited URL (urls table) to an attacker-run "paste" page --
     the flag sits in the URL's own query string.
  2  a visited URL to a webmail login endpoint with a leaked
     "token=" query parameter -- the flag is that token value.
  3  a downloads-table entry: a tool the attacker pulled down, with
     the flag embedded in its target (saved-as) file name.
  4  a downloads-table entry: the HTTP referrer URL that led to that
     download carries a second flag in its own query string.
  5  a stolen session cookie (Cookies table) for the "payroll" app --
     the flag IS the cookie's value, exactly as a real stolen-session
     cookie would look.
  6  a second stolen cookie, a different host/app -- same technique,
     different session.
  7  a directly-TYPED url (urls.typed_count > 0, i.e. someone typed
     this address rather than clicking a link) to an internal admin
     panel -- the flag is in the page title recorded for that visit.
  8  a visit (visits table) whose transition type marks it as a form
     submission (login) -- the flag sits in that URL's query string.
  9  the single most RECENT visit in the whole history (by
     last_visit_time) -- the flag is in that URL.
 10  a Chrome "keyword_search_terms" entry -- something the attacker
     searched for -- the flag is the literal search term.
"""
import os
import shutil
import sqlite3
import sys
import tempfile
import zipfile

sys.path.insert(0, os.path.dirname(__file__))
from generate_flags import flag_for  # noqa: E402

CHROME_EPOCH_OFFSET_US = 11644473600 * 1_000_000  # 1601-01-01 -> 1970-01-01, in microseconds


def chrome_time(unix_seconds: float) -> int:
    """Chrome/WebKit timestamp: microseconds since 1601-01-01 UTC."""
    return int(unix_seconds * 1_000_000) + CHROME_EPOCH_OFFSET_US


def build_history(path: str, secret: str, base_ts: float):
    con = sqlite3.connect(path)
    cur = con.cursor()
    cur.executescript(
        """
        CREATE TABLE urls(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url LONGVARCHAR,
            title LONGVARCHAR,
            visit_count INTEGER DEFAULT 0 NOT NULL,
            typed_count INTEGER DEFAULT 0 NOT NULL,
            last_visit_time INTEGER NOT NULL,
            hidden INTEGER DEFAULT 0 NOT NULL
        );
        CREATE TABLE visits(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url INTEGER NOT NULL,
            visit_time INTEGER NOT NULL,
            from_visit INTEGER,
            transition INTEGER DEFAULT 0 NOT NULL,
            segment_id INTEGER,
            visit_duration INTEGER DEFAULT 0 NOT NULL
        );
        CREATE TABLE downloads(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            guid VARCHAR NOT NULL,
            current_path LONGVARCHAR,
            target_path LONGVARCHAR,
            start_time INTEGER NOT NULL,
            referrer VARCHAR NOT NULL,
            tab_url VARCHAR NOT NULL,
            total_bytes INTEGER NOT NULL,
            state INTEGER NOT NULL,
            danger_type INTEGER NOT NULL
        );
        CREATE TABLE keyword_search_terms(
            keyword_id INTEGER NOT NULL,
            url_id INTEGER NOT NULL,
            term LONGVARCHAR NOT NULL
        );
        """
    )

    def add_url(url, title, visit_count, typed_count, ts, hidden=0):
        cur.execute(
            "INSERT INTO urls(url, title, visit_count, typed_count, last_visit_time, hidden) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (url, title, visit_count, typed_count, chrome_time(ts), hidden),
        )
        return cur.lastrowid

    def add_visit(url_id, ts, transition=0, from_visit=None):
        cur.execute(
            "INSERT INTO visits(url, visit_time, from_visit, transition) VALUES (?, ?, ?, ?)",
            (url_id, chrome_time(ts), from_visit, transition),
        )
        return cur.lastrowid

    t = base_ts

    # Decoys: ordinary, boring workday browsing -- no flags here.
    decoys = [
        ("https://mail.corp.latchkey-client.example/inbox", "Inbox - Corp Webmail"),
        ("https://intranet.corp.latchkey-client.example/", "Corp Intranet Home"),
        ("https://calendar.corp.latchkey-client.example/today", "Today - Calendar"),
        ("https://news.ycombinator.com/", "Hacker News"),
        ("https://docs.corp.latchkey-client.example/handbook", "Employee Handbook"),
    ]
    for url, title in decoys:
        t += 180
        uid = add_url(url, title, 1, 0, t)
        add_visit(uid, t, transition=1)

    # Flag 1: visit to an attacker "paste"-style page, flag in the query string.
    t += 240
    f1 = flag_for(secret, 1)
    url1 = f"https://pastebin-mirror.example/raw/9f31?note={f1}"
    uid1 = add_url(url1, "9f31 - Pastebin Mirror", 1, 0, t)
    add_visit(uid1, t, transition=0)

    # Flag 2: webmail-style page with a leaked session token in the URL itself.
    t += 90
    f2 = flag_for(secret, 2)
    url2 = f"https://webmail.corp.latchkey-client.example/sso/callback?token={f2}"
    uid2 = add_url(url2, "SSO Callback", 2, 1, t)
    add_visit(uid2, t, transition=5)  # 5 = generated/redirect-ish

    # Flag 3 + 4: a download and the referrer page that led to it.
    t += 300
    f4 = flag_for(secret, 4)
    referrer_url = f"https://tools-mirror.example/net-utility?ref={f4}"
    uid_ref = add_url(referrer_url, "NetUtility Download Page", 1, 0, t)
    add_visit(uid_ref, t, transition=0)

    t += 20
    f3 = flag_for(secret, 3)
    cur.execute(
        "INSERT INTO downloads(guid, current_path, target_path, start_time, referrer, "
        "tab_url, total_bytes, state, danger_type) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "a1b2c3d4-0000-4fab-9d11-000000000001",
            f"/home/jdoe/Downloads/netutil_{f3}.exe",
            f"/home/jdoe/Downloads/netutil_{f3}.exe",
            chrome_time(t),
            referrer_url,
            referrer_url,
            482304,
            1,  # 1 = COMPLETE
            0,
        ),
    )

    # Flags 5 + 6: stolen session cookies for two different internal apps.
    t += 400
    decoys2 = [
        ("https://vpn.corp.latchkey-client.example/portal", "VPN Portal"),
    ]
    for url, title in decoys2:
        t += 60
        uid = add_url(url, title, 1, 0, t)
        add_visit(uid, t, transition=1)

    # Flag 7: directly-typed URL to an internal admin panel.
    t += 500
    f7 = flag_for(secret, 7)
    url7 = "https://admin.corp.latchkey-client.example/panel"
    uid7 = add_url(url7, f"Admin Panel -- session note {f7}", 3, 2, t)
    add_visit(uid7, t, transition=1)  # typed

    # Flag 8: a visit marked as a form submission (login), flag in query string.
    t += 30
    f8 = flag_for(secret, 8)
    url8 = f"https://admin.corp.latchkey-client.example/panel/login?csrf={f8}"
    uid8 = add_url(url8, "Admin Panel -- Login", 1, 0, t)
    add_visit(uid8, t, transition=7, from_visit=uid7)  # 7 = FORM_SUBMIT

    # Flag 9: the single most recent visit in the whole history.
    t += 600
    f9 = flag_for(secret, 9)
    url9 = f"https://exfil-drop.example/upload/complete?receipt={f9}"
    uid9 = add_url(url9, "Upload Complete", 1, 0, t)
    add_visit(uid9, t, transition=0)

    # Flag 10: a search term the attacker typed into the omnibox/search engine.
    f10 = flag_for(secret, 10)
    cur.execute(
        "INSERT INTO keyword_search_terms(keyword_id, url_id, term) VALUES (?, ?, ?)",
        (1, uid9, f"how to clear chrome history after {f10}"),
    )

    con.commit()
    con.close()
    return t


def build_cookies(path: str, secret: str, base_ts: float):
    con = sqlite3.connect(path)
    cur = con.cursor()
    cur.executescript(
        """
        CREATE TABLE cookies(
            creation_utc INTEGER NOT NULL,
            host_key TEXT NOT NULL,
            name TEXT NOT NULL,
            value TEXT NOT NULL,
            path TEXT NOT NULL,
            expires_utc INTEGER NOT NULL,
            is_secure INTEGER NOT NULL,
            is_httponly INTEGER NOT NULL,
            last_access_utc INTEGER NOT NULL
        );
        """
    )

    def add_cookie(host, name, value, ts):
        cur.execute(
            "INSERT INTO cookies(creation_utc, host_key, name, value, path, expires_utc, "
            "is_secure, is_httponly, last_access_utc) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (chrome_time(ts), host, name, value, "/", chrome_time(ts + 86400), 1, 1, chrome_time(ts)),
        )

    t = base_ts
    # Decoy cookies -- ordinary session/preference cookies, no flags.
    add_cookie(".corp.latchkey-client.example", "pref_theme", "dark", t)
    add_cookie(".corp.latchkey-client.example", "_ga", "GA1.2.111111111.1690000000", t)

    f5 = flag_for(secret, 5)
    add_cookie("payroll.corp.latchkey-client.example", "session_id", f5, t + 10)

    f6 = flag_for(secret, 6)
    add_cookie("admin.corp.latchkey-client.example", "admin_session", f6, t + 20)

    con.commit()
    con.close()


def build(secret: str, out_dir: str):
    os.makedirs(out_dir, exist_ok=True)
    base_ts = 1766275200.0  # fixed, deterministic base time (2025-12-20T00:00:00Z-ish)

    with tempfile.TemporaryDirectory() as tmp:
        history_path = os.path.join(tmp, "History")
        cookies_path = os.path.join(tmp, "Cookies")
        build_history(history_path, secret, base_ts)
        build_cookies(cookies_path, secret, base_ts)

        zip_path = os.path.join(out_dir, "browser_profile.zip")
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.write(history_path, arcname="Default/History")
            zf.write(cookies_path, arcname="Default/Cookies")

    return zip_path


if __name__ == "__main__":
    secret = os.environ.get("CTF_SECRET")
    if not secret:
        print("CTF_SECRET not set", file=sys.stderr)
        sys.exit(1)
    out_dir = sys.argv[1] if len(sys.argv) > 1 else "."
    path = build(secret, out_dir)
    print(f"Wrote {path} ({os.path.getsize(path)} bytes)")
