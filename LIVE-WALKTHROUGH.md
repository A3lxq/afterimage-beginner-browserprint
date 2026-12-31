# afterimage-beginner-browserprint — live-platform walkthrough

Verified for real on 2026-12-31: provisioned a real per-team instance
through a live `ctf-orchestrator`, downloaded the box's generated
artifact over the network exactly as a player would, and recovered all
10 flags by querying real Chrome-schema SQLite databases with plain
`sqlite3` -- no shortcuts. All 10 flags matched the platform's own
`HMAC-SHA256(team_secret, f"{box_id}:{n}")[:10]` derivation exactly,
confirmed by submitting each one through the real player API and
getting `{"correct": true}` back. No bugs found in this box -- the
service itself is a static Flask download with no attack surface
("There is nothing to attack here" per its own index page), by design.

## Verified chain

```
# The box serves one artifact: browser_profile.zip, generated fresh
# at container start, containing real Chrome "Default/History" and
# "Default/Cookies" SQLite databases.
curl -o browser_profile.zip http://<entry_host>:<entry_port>/artifacts/browser_profile.zip
unzip browser_profile.zip

# Flag 1: urls.url query string (note=) on a visit to a pastebin-mirror
sqlite3 Default/History "SELECT url FROM urls WHERE url LIKE '%pastebin%'"

# Flag 2: urls.url query string (token=) on the webmail SSO callback
sqlite3 Default/History "SELECT url FROM urls WHERE url LIKE '%sso%'"

# Flag 3: downloads.target_path filename (netutil_<flag>.exe)
sqlite3 Default/History "SELECT target_path FROM downloads"

# Flag 4: downloads.referrer query string (ref=)
sqlite3 Default/History "SELECT referrer FROM downloads"

# Flag 5: Cookies.value for the payroll.corp... session_id cookie
sqlite3 Default/Cookies "SELECT value FROM cookies WHERE host_key LIKE '%payroll%'"

# Flag 6: Cookies.value for the admin.corp... admin_session cookie
sqlite3 Default/Cookies "SELECT value FROM cookies WHERE host_key LIKE '%admin%'"

# Flag 7: urls.title on the one URL with typed_count > 0 (a manually
# typed address, not a clicked link) -- the admin panel
sqlite3 Default/History "SELECT title FROM urls WHERE typed_count > 0"

# Flag 8: urls.url query string (csrf=) on the login page visit, found
# by following visits.from_visit backwards from the FORM_SUBMIT-
# transition visit (transition 7) to the page that submitted it
sqlite3 Default/History "SELECT v.id, v.from_visit, v.transition, u.url FROM visits v JOIN urls u ON u.id = v.url"

# Flag 9: urls.url on the single most-recent visit by last_visit_time
# -- the exfil-drop.example upload/complete confirmation page
sqlite3 Default/History "SELECT url FROM urls ORDER BY last_visit_time DESC LIMIT 1"

# Flag 10: keyword_search_terms.term, a literal search-bar query string
sqlite3 Default/History "SELECT term FROM keyword_search_terms"
```

Every flag value above is `HLC{<10 hex chars>}`, independently
cross-checked against
`hmac.new(team_secret, f"afterimage-beginner-browserprint:{n}", hashlib.sha256).hexdigest()[:10]`
for the `team_secret` the orchestrator was given at instance-create
time -- confirming a live submission on the real platform accepts
these. Also directly confirmed the flags are genuinely per-team: the
same flag 10 came back different for two different teams'
instances of this exact box.
