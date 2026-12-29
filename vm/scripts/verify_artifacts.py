#!/usr/bin/env python3
"""
Shared forensic-extraction core for afterimage-beginner-browserprint.

Independently re-opens the two real SQLite databases (History,
Cookies) with a fresh sqlite3 connection and queries them with plain
SQL -- never imports or calls anything from generate_artifacts.py /
the generator. This is the real "open a browser's History/Cookies
database and query it" technique, the same thing a real tool like
DB Browser for SQLite or a `sqlite3` CLI session would do.

Usage: python3 verify_artifacts.py <path-to-extracted-Default-dir>
  (the directory must contain History and Cookies files, i.e. the
  extracted contents of browser_profile.zip's Default/ folder)
Prints a JSON object {"1": "<flag>", ..., "10": "<flag>"} to stdout.
"""
import json
import os
import re
import sqlite3
import sys

FLAG_RE = re.compile(r"(" + re.escape(os.environ.get("FLAG_PREFIX", "HLC")) + r"\{[0-9a-f]{10}\})")


def find_flag(text):
    if text is None:
        return None
    m = FLAG_RE.search(text)
    return m.group(1) if m else None


def main():
    profile_dir = sys.argv[1]
    history_path = os.path.join(profile_dir, "History")
    cookies_path = os.path.join(profile_dir, "Cookies")

    results = {}

    hcon = sqlite3.connect(f"file:{history_path}?mode=ro", uri=True)
    hcur = hcon.cursor()

    # Flags 1, 2: flags embedded directly in a visited URL's own
    # query string (urls.url).
    hcur.execute("SELECT url FROM urls ORDER BY id")
    url_flags = []
    for (url,) in hcur.fetchall():
        f = find_flag(url)
        if f:
            url_flags.append(f)
    if len(url_flags) >= 1:
        results["1"] = url_flags[0]
    if len(url_flags) >= 2:
        results["2"] = url_flags[1]

    # Flags 3, 4: the downloads table's target path and its referrer.
    hcur.execute("SELECT target_path, referrer FROM downloads")
    row = hcur.fetchone()
    if row:
        target_path, referrer = row
        f3 = find_flag(target_path)
        f4 = find_flag(referrer)
        if f3:
            results["3"] = f3
        if f4:
            results["4"] = f4

    # Flag 7: a directly-typed URL (typed_count > 0) -- flag is in
    # that URL's recorded page title.
    hcur.execute("SELECT title FROM urls WHERE typed_count > 0 ORDER BY id")
    for (title,) in hcur.fetchall():
        f = find_flag(title)
        if f:
            results["7"] = f
            break

    # Flag 8: a visits row marked as a form submission (transition
    # code 7), joined back to its URL's query string.
    hcur.execute(
        "SELECT urls.url FROM visits JOIN urls ON urls.id = visits.url "
        "WHERE visits.transition = 7"
    )
    for (url,) in hcur.fetchall():
        f = find_flag(url)
        if f:
            results["8"] = f
            break

    # Flag 9: the single most recent visit in the whole history.
    hcur.execute("SELECT url FROM urls ORDER BY last_visit_time DESC LIMIT 1")
    row = hcur.fetchone()
    if row:
        f = find_flag(row[0])
        if f:
            results["9"] = f

    # Flag 10: a literal searched term.
    hcur.execute("SELECT term FROM keyword_search_terms")
    for (term,) in hcur.fetchall():
        f = find_flag(term)
        if f:
            results["10"] = f
            break

    hcon.close()

    # Flags 5, 6: stolen session cookies -- the cookie VALUE itself is
    # the flag.
    ccon = sqlite3.connect(f"file:{cookies_path}?mode=ro", uri=True)
    ccur = ccon.cursor()
    ccur.execute("SELECT host_key, value FROM cookies ORDER BY creation_utc")
    cookie_flags = []
    for host, value in ccur.fetchall():
        f = find_flag(value)
        if f:
            cookie_flags.append((host, f))
    if len(cookie_flags) >= 1:
        results["5"] = cookie_flags[0][1]
    if len(cookie_flags) >= 2:
        results["6"] = cookie_flags[1][1]
    ccon.close()

    print(json.dumps(results))


if __name__ == "__main__":
    main()
