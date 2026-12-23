# Afterimage -- Browser Print

![banner](banner.jpeg)

**Difficulty: Beginner tier.** The second of eight tiers in
**Afterimage**, a digital-forensics-and-incident-response game --
following Latchkey Forensics' consultants through one case file per
tier. Each box hands you artifacts to analyse, never a service to
break into.

**This box is forensics only -- there is no live target.** Download
`browser_profile.zip`, containing two real, genuine SQLite databases
built with Chrome's own `History` and `Cookies` table schemas, and
recover all 10 flags purely by querying them: visited URLs, a
download and its referrer, stolen session cookies, a directly-typed
URL, a form-submission visit, the most recent visit, and a search
term.

> See [`STORY.md`](STORY.md) for the case file.

## The flag chain

All 10 flags are genuinely recoverable from the one shipped artifact
-- no decoys, nothing shaped like a flag is fake.

1. **Pastebin-style visit.** One visited URL's own query string
   carries the flag directly.
2. **Leaked SSO token.** A visit to a webmail SSO callback URL with a
   `token=` query parameter -- that token is the flag.
3. **Download target path.** The `downloads` table's saved-as file
   name carries a second flag.
4. **Download referrer.** The same download row's `referrer` /
   `tab_url` -- the page that led to the download -- carries a third
   flag in its own query string.
5-6. **Stolen session cookies.** Two rows in the `Cookies` database's
   `cookies` table, one per internal app, whose `value` column *is*
   the flag -- exactly how a real stolen session cookie looks.
7. **Directly-typed URL.** A row in `urls` with `typed_count > 0`
   (someone typed this address, rather than clicking a link) --  its
   page `title` carries the flag.
8. **Form-submission visit.** A `visits` row whose `transition` value
   marks it as a login form submission, pointing at a URL whose query
   string carries the flag.
9. **Most recent visit.** Sort `urls` by `last_visit_time` -- the
   single most recent entry in the whole history carries the flag.
10. **Search term.** The `keyword_search_terms` table holds one
    literal searched phrase containing the flag.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source, which
the orchestrator pulls in as a git submodule under its own
`boxes-src/afterimage-beginner-browserprint/`.

To build and run it standalone for testing:
```bash
cd docker
docker build -t ctf-boxes/afterimage-beginner-browserprint:latest -f Dockerfile ..
docker run -d -e CTF_SECRET=<any-string> -p 5000:5000 \
    ctf-boxes/afterimage-beginner-browserprint:latest
```

Then just download and analyse:
```bash
curl -O http://<host>:5000/artifacts/browser_profile.zip
unzip browser_profile.zip
sqlite3 Default/History "select url, title from urls;"
sqlite3 Default/Cookies "select host_key, name, value from cookies;"
```

## Flag format

`HLC{xxxxxxxxxx}` -- submit exactly as found.

## Rules

- No decoy flags: everything matching the flag format is real and counts.
- There is no live target in this box. Nothing here needs to be scanned,
  logged into, or attacked -- analyse `browser_profile.zip`.

## More

- [`STORY.md`](STORY.md) -- the in-universe case file
- [`vm/README.md`](vm/README.md) -- native VM/OVA build details
