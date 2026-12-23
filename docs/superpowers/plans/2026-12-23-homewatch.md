# Homewatch Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A home network watcher that everyone at home knows about, runnable on demo data now and on a real network later.

**Architecture:** A Flask web app over one SQLite file. Small modules hold the rules (devices, visits, health, blocking); demo data or real sources (network scan, AdGuard Home, internet probes) feed them.

**Tech Stack:** Python 3.11+, Flask, SQLite (stdlib), segno (QR codes), pytest, AdGuard Home (external), Linux.

**Spec:** `docs/superpowers/specs/2026-12-23-homewatch-design.md`

## Global Constraints

- Never record search words, page contents, messages or passwords. No traffic interception.
- Site history is kept only for devices of kind `person`, `shared` or `gadget`. `guest` and unnamed devices: none.
- Homewatch deletes records after 30 days. AdGuard Home's query log is kept 24 hours.
- No hidden mode: whatever is recorded or blocked for a device shows on its "My activity" page.
- Demo mode changes nothing on a network and sends nothing off the machine.
- Green means normal, orange means look here, and the text says it too. Pages work at 390px and 1200px wide.
- One manager password (hashed). Every form post carries a CSRF token. Requests from non-private addresses get 403.
- Functions that depend on time take `now: int` (UTC epoch seconds). Pages show local time.
- Every commit ends with the session's attribution lines. Push to `claude/inspiring-carson-si37dj`.

## Review Focus

1. A device's IP address is reused by another device: visits and "My activity" must not show the previous owner's history (Tasks 2, 3, 6).
2. AdGuard Home is unreachable or restarts: no crash, no duplicate visits, catch up afterwards (Task 8).
3. Homewatch was off or asleep: a gap, never an outage (Task 4).
4. Device names or site names containing HTML or AdGuard rule characters: shown as text, never injected (Tasks 5, 12).
5. Bedtime that crosses midnight, such as 21:00 to 07:00 (Task 11).

## Files

```
pyproject.toml            homewatch/__main__.py   (demo | run | set-password)
homewatch/db.py           homewatch/devices.py    homewatch/visits.py
homewatch/health.py       homewatch/blocking.py   homewatch/reports.py
homewatch/demo.py         homewatch/notify.py     homewatch/runner.py
homewatch/sources/{scan,adguard,probes}.py
homewatch/web/{app,auth,manager,public,protect,extras}.py  web/templates/  web/static/style.css
tests/test_<module>.py    tests/conftest.py       docs/setup.md  install.sh
```

Each task follows the same cycle: write the listed tests, run `pytest <file> -v` and see them fail, implement, run `pytest -v` and see everything pass, commit.

---

## Stage 1: see what is happening

### Task 1: Project and database

**Files:** `pyproject.toml`, `homewatch/db.py`, `tests/conftest.py`, `tests/test_db.py`, `.gitignore`

**Produces:**
- `db.connect(path: str) -> sqlite3.Connection` (Row factory, schema applied)
- `db.get(conn, key: str, default: str | None = None) -> str | None`, `db.set(conn, key, value: str)`
- Tables: `devices(id, mac UNIQUE, ip, maker, name, kind, owner, first_seen, last_seen, unrecognised)`, `visits(id, device_id, time, domain, blocked)`, `daily_counts(day, category, count)`, `checks(time, router_ok, a_ok, b_ok)`, `outages(id, start, end, cause)`, `gaps(start, end)`, `speeds(time, down, up)`, `schedules(id, device_id, label, start, end, days)`, `requests(id, device_id, domain, time, status)`, `settings(key, value)`
- Fixture `conn`: a fresh database in `tmp_path`.

```python
def test_settings_survive_reconnect(tmp_path):
    p = str(tmp_path / "h.db")
    db.set(db.connect(p), "plan_mbps", "100")
    assert db.get(db.connect(p), "plan_mbps") == "100"
```

- [ ] Test, fail, implement, pass, commit

### Task 2: Devices

**Files:** `homewatch/devices.py`, `tests/test_devices.py`

**Produces:**
- `Seen(mac: str, ip: str, maker: str)` (dataclass)
- `record_scan(conn, seen: list[Seen], now) -> list[int]` returns ids of new devices; clears that IP from any other device
- `assign(conn, id, name, kind, owner=None)`; kind in `person|shared|gadget|guest`, else `ValueError`
- `link(conn, new_id, old_id)`: old record takes the new MAC and IP; new record is deleted
- `mark_unrecognised(conn, id)`
- `by_ip(conn, ip, now) -> Row | None`: only if `now - last_seen <= 300`
- `keeps_history(row) -> bool`; `is_online(row, now) -> bool` (same 300s)

```python
def test_new_device_reported_once(conn):
    s = [Seen("AA:BB:CC:00:00:01", "192.168.1.5", "Acme")]
    assert len(record_scan(conn, s, 1000)) == 1
    assert record_scan(conn, s, 1060) == []

def test_reused_ip_belongs_to_new_device(conn):
    record_scan(conn, [Seen("aa:00:00:00:00:01", "192.168.1.5", "")], 1000)
    [b] = record_scan(conn, [Seen("aa:00:00:00:00:02", "192.168.1.5", "")], 1060)
    assert by_ip(conn, "192.168.1.5", 1070)["id"] == b

def test_stale_ip_matches_nobody(conn):
    record_scan(conn, [Seen("aa:00:00:00:00:01", "192.168.1.5", "")], 1000)
    assert by_ip(conn, "192.168.1.5", 1301) is None
```

- [ ] Test (also: MAC case is ignored; `link` keeps name and history), fail, implement, pass, commit

### Task 3: Visits

**Files:** `homewatch/visits.py`, `tests/test_visits.py`

**Consumes:** `devices.by_ip`, `devices.keeps_history`
**Produces:**
- `Query(time: int, ip: str, domain: str, blocked: str | None)`; `blocked` is `None|"threat"|"ads"|"schedule"|"rule"`
- `ingest(conn, queries, now) -> int` (number stored). A query is attributed only if the IP's device is current **and** `query.time >= first_seen - 300`. Blocked queries of any device add to `daily_counts`.
- `for_device(conn, id, since, limit=200) -> list[Row]`: newest first, repeats of a domain within 5 minutes collapsed
- `online_seconds(conn, id, since, until) -> int`: count of distinct 5-minute buckets with a visit × 300
- `purge(conn, now)`: removes anything older than `30*86400` from visits, checks, outages, gaps, speeds, requests, daily_counts

```python
def test_guest_and_unnamed_have_no_history(conn):
    [d] = record_scan(conn, [Seen("aa:00:00:00:00:01", "192.168.1.5", "")], 1000)
    q = [Query(1010, "192.168.1.5", "example.com", None)]
    assert ingest(conn, q, 1020) == 0
    assign(conn, d, "Visitor", "guest")
    assert ingest(conn, q, 1020) == 0

def test_purge_after_30_days(conn):
    d = make_person(conn, "192.168.1.5", 1000)   # helper in conftest
    ingest(conn, [Query(1000, "192.168.1.5", "example.com", None)], 1000)
    purge(conn, 1000 + 30 * 86400 + 1)
    assert for_device(conn, d, 0) == []
```

- [ ] Test (also: a query older than the device's first sighting is dropped), fail, implement, pass, commit

### Task 4: Internet health

**Files:** `homewatch/health.py`, `tests/test_health.py`

**Produces:**
- `record_check(conn, now, router_ok: bool, a_ok: bool, b_ok: bool)`
- `Status(state: str, cause: str | None)`; `current(conn, now) -> Status`: `up|down|unknown`, unknown if the last check is over 180s old
- `outages(conn, since) -> list[Row]`; `gaps(conn, since) -> list[Row]`
- `record_speed(conn, now, down: float, up: float)`; `speeds(conn, since) -> list[Row]`

Rules: an outage opens when both services fail on two checks in a row, starting at the first failure; cause `home` if the router failed, else `provider`. It ends at the first check where either succeeds. If over 180s passed since the last check, record a gap, close any open outage at the last check, and restart the failure count.

```python
def test_one_failure_is_not_an_outage(conn):
    record_check(conn, 0, True, False, False)
    record_check(conn, 60, True, True, False)
    assert outages(conn, 0) == []

def test_two_failures_open_provider_outage(conn):
    record_check(conn, 0, True, False, False)
    record_check(conn, 60, True, False, False)
    assert current(conn, 60) == Status("down", "provider")
    assert outages(conn, 0)[0]["start"] == 0

def test_time_off_is_a_gap_not_an_outage(conn):
    record_check(conn, 0, True, False, False)
    record_check(conn, 3600, True, False, False)
    assert outages(conn, 0) == []
    assert gaps(conn, 0)[0]["end"] == 3600
```

- [ ] Test, fail, implement, pass, commit

### Task 5: Manager pages

**Files:** `web/app.py`, `web/auth.py`, `web/manager.py`, `web/templates/{base,login,home,device}.html`, `web/static/style.css`, `tests/test_web_manager.py`

**Consumes:** Tasks 2 to 4
**Produces:**
- `create_app(db_path: str, clock: Callable[[], int], actions: Actions) -> Flask`; `Actions` has `test_speed()` and `apply_rules()`, both no-ops by default
- `auth.set_password(conn, pw)`, `@auth.manager_required` (redirects to `/login`)
- Routes: `GET /` , `GET /device/<id>`, `POST /device/<id>` (name, kind, owner, link), `POST /device/<id>/not-ours`, `POST /speed-test`
- Fixtures `client`, `manager_client` (signed in; posts include the CSRF token)

Home, top to bottom: new-device alert (only if an unnamed device exists) with "Name it" and "Not ours"; devices online, speed, outages; device list; selected device's sites; 7-day speed chart as inline SVG. "Not ours" shows: "Change your Wi-Fi password. Homewatch does not block this device."

```python
def test_home_needs_sign_in(client):
    assert client.get("/").status_code == 302

def test_device_name_is_escaped(manager_client, conn):
    d = make_person(conn, "192.168.1.5", 1000, name="<script>x</script>")
    assert b"<script>x" not in manager_client.get("/").data

def test_outside_address_refused(client):
    assert client.get("/login", environ_base={"REMOTE_ADDR": "8.8.8.8"}).status_code == 403
```

- [ ] Test (also: wrong password stays out; post without CSRF token gets 400), fail, implement, pass, commit

### Task 6: Pages for everyone

**Files:** `web/public.py`, `web/templates/{my_activity,status}.html`, `tests/test_web_public.py`

**Produces:** `GET /me` (identified by `by_ip(request.remote_addr)`), `GET /status`; neither needs sign-in.

`/me` lists: recorded (website names and times, when the device is online); not recorded (what you search or type, which pages you read, messages, photos, passwords); today's sites; "You and the household managers can see this. Deleted after 30 days." Shared devices add "Several people use this device." Guest and unnamed devices read "No site history is kept for this device." `/status` shows up, down with cause, or unknown, and the last speed.

```python
def test_me_shows_only_own_device(client, conn):
    mine = make_person(conn, "192.168.1.5", NOW, mac="aa:00:00:00:00:01")
    make_person(conn, "192.168.1.6", NOW, mac="aa:00:00:00:00:02")
    ingest(conn, [Query(NOW, "192.168.1.5", "mine.test", None),
                  Query(NOW, "192.168.1.6", "theirs.test", None)], NOW)
    page = client.get("/me", environ_base={"REMOTE_ADDR": "192.168.1.5"}).data
    assert b"mine.test" in page and b"theirs.test" not in page
```

- [ ] Test (also: unknown address shows no history), fail, implement, pass, commit

### Task 7: Demo mode

**Files:** `homewatch/demo.py`, `homewatch/__main__.py`, `tests/test_demo.py`, `README.md`

**Produces:** `demo.seed(conn, now)`: 7 devices (one unnamed, one guest, one shared, one gadget), a day of visits, 7 days of speeds, one 12-minute provider outage. `python -m homewatch demo` serves on port 8080 with password `demo`, a "Sample data" banner, and a clock tick that keeps demo devices online. `/me?device=<id>` previews a device in demo mode only.

```python
def test_demo_seed_covers_screens(conn):
    seed(conn, NOW)
    assert len(all_devices(conn)) == 7
    assert len(outages(conn, 0)) == 1
def test_preview_refused_outside_demo(client): ...  # /me?device=<other id> shows nothing of that device
```

- [ ] Test, fail, implement, pass, commit
- [ ] Run the demo, screenshot `/` and `/me` at 1200px and 390px, fix layout problems, send the screenshots to the user, push

### Task 8: Real network sources

**Files:** `sources/{scan,adguard,probes}.py`, `runner.py`, `notify.py`, `tests/test_sources.py`, `tests/test_runner.py`

**Produces:**
- `scan.parse_neigh(json_text: str) -> list[Seen]`; `scan.scan(subnet: str) -> list[Seen]` (ping sweep, then `ip -j neigh`; maker from `/usr/share/ieee-data/oui.txt`, else "Unknown maker")
- `adguard.AdGuard(url, user, password, http=...)`; `.queries_since(t: int) -> list[Query]` via `GET /control/querylog`, paging back to `t`
- `probes.router_ok(ip) -> bool` (ping); `probes.service_ok(host) -> bool` (TCP 443; `1.1.1.1`, `8.8.8.8`); `probes.speed_test() -> tuple[float, float]` (Cloudflare `speed.cloudflare.com/__down` and `/__up`)
- `notify.send_new_device(token, chat_id, name_or_maker, now)`: message holds only that and the time
- `runner.tick(conn, sources, now)`: every 60s scan, ingest, check; purge daily; speed test every `speed_hours` (default 6). The query cursor advances only after a successful ingest.

Check field names against AdGuard Home's published `openapi.yaml` before writing the parser, and save a sample response as the test fixture. Tests use fakes; nothing touches the network.

```python
def test_adguard_down_keeps_cursor_and_app_alive(conn):
    src = FakeSources(adguard_error=True)
    tick(conn, src, 1000)
    assert db.get(conn, "query_cursor") is None

def test_same_queries_twice_stored_once(conn): ...  # two ticks, same fake log, one visit
```

- [ ] Test (also: `FAILED` neighbour entries skipped; Telegram failure does not stop the tick), fail, implement, pass, commit

### Task 9: Setup guide

**Files:** `docs/setup.md`, `install.sh`, `README.md`

`install.sh` creates a virtualenv, installs Homewatch and a systemd service (`homewatch run`). The guide covers: fixed address; installing AdGuard Home from its official instructions, with admin password and query log retention 24 hours; manager password; router DNS setting (note the old value); DHCP and IPv6 cases; checking it works; naming devices; telling the household; Telegram; switching back; the spec's "Limits to tell the household".

- [ ] Write, run `bash -n install.sh`, install into a clean virtualenv and start `python -m homewatch demo`, commit, push

## Stage 2: protect the home

### Task 10: Blocking switches

**Files:** `blocking.py`, `web/protect.py`, `templates/blocking.html`, `tests/test_blocking.py`

**Produces:**
- `build_rules(conn, now) -> list[str]`
- `merge_rules(existing: list[str], ours: list[str]) -> list[str]`: ours sit between `! homewatch-begin` and `! homewatch-end`; other rules are untouched
- `AdGuard.set_switches(threats: bool, ads: bool)`, `AdGuard.set_rules(rules)`; `Actions.apply_rules()` calls both
- `GET/POST /blocking` (manager)

Threats use AdGuard safe browsing plus its malware list; ads and trackers use its default filter list. `/me` states which are on and lists blocked sites.

```python
def test_merge_keeps_other_rules():
    out = merge_rules(["||mine.test^", "! homewatch-begin", "old", "! homewatch-end"], ["new"])
    assert out == ["||mine.test^", "! homewatch-begin", "new", "! homewatch-end"]
```

- [ ] Test, fail, implement, pass, commit

### Task 11: Bedtime and focus hours

**Files:** `blocking.py`, `web/protect.py`, `tests/test_blocking.py`

**Produces:** `active(schedule: Row, now) -> bool` (local time; `days` is the day the window starts). `build_rules` emits `/.*/$client='<ip>'` for each device with an active schedule; the runner re-applies when the rule list changes. `POST /schedules`, `POST /schedules/<id>/delete`. `/me` shows the device's schedules.

```python
def test_window_crossing_midnight():
    s = {"start": "21:00", "end": "07:00", "days": "0"}   # Monday
    assert active(s, local(2026, 12, 21, 23, 0))      # Monday night
    assert active(s, local(2026, 12, 22, 6, 59))      # Tuesday morning
    assert not active(s, local(2026, 12, 22, 7, 0))
    assert not active(s, local(2026, 12, 21, 6, 0))   # belongs to Sunday
```

- [ ] Test (also: rule follows the device to a new IP), fail, implement, pass, commit

### Task 12: Please unblock

**Files:** `blocking.py`, `web/{public,protect}.py`, `tests/test_requests.py`

**Produces:** `request_unblock(conn, device_id, domain, now)` raising `ValueError` unless the domain is a plain hostname; `decide(conn, request_id, approve: bool)`. Approval adds `@@||<domain>^$client='<ip>'`. Bedtime still wins: emit the schedule rule with `$important`. Routes `POST /me/unblock`, `POST /requests/<id>`; pending requests show on home, the outcome on `/me`.

```python
@pytest.mark.parametrize("bad", ["a.test^$important", "||*", "x y.test", "", "a.test\n||b"])
def test_rule_characters_refused(conn, bad):
    with pytest.raises(ValueError):
        request_unblock(conn, 1, bad, NOW)
```

- [ ] Test, fail, implement, pass, commit, push

## Stage 3: useful to everyone

### Task 13: Weekly summary

**Files:** `reports.py`, `runner.py`, `web/manager.py`, `tests/test_reports.py`

**Produces:** `weekly(conn, now) -> Summary(outages: int, outage_minutes: int, avg_down: float | None, new_devices: int, blocked: int)`; `summary_text(s) -> str`. Card on home; sent by Telegram once every 7 days if connected. It names no site and no person.

```python
def test_summary_names_no_sites(conn):
    seed(conn, NOW)
    text = summary_text(weekly(conn, NOW))
    assert all(r["domain"] not in text for r in conn.execute("select domain from visits"))
```

- [ ] Test (also: an empty week gives zeros and `avg_down is None`), fail, implement, pass, commit

### Task 14: Provider report

**Files:** `reports.py`, `web/extras.py`, `templates/provider.html`, `tests/test_reports.py`

**Produces:** `provider_report(conn, since, now, plan_mbps: float | None) -> dict` with keys `tests, avg_down, min_down, percent_of_plan, outages, gaps`; `GET/POST /report` (manager), with print styles. Home-network outages are listed separately from provider outages.

```python
def test_percent_of_plan(conn):
    record_speed(conn, NOW, 50.0, 10.0)
    assert provider_report(conn, 0, NOW, 100.0)["percent_of_plan"] == 50
    assert provider_report(conn, 0, NOW, None)["percent_of_plan"] is None
```

- [ ] Test, fail, implement, pass, commit

### Task 15: Tracker report

**Files:** `reports.py`, `web/extras.py`, `templates/trackers.html`, `tests/test_reports.py`

**Produces:** `trackers(conn, since) -> list[tuple[str, int, list[str]]]` (gadget name, blocked `ads` count, top 5 domains), gadgets only; `GET /trackers` (manager). The page says it needs ad and tracker blocking to be on.

```python
def test_only_gadgets_listed(conn):  # one gadget and one person, both with blocked "ads" visits
    ...
    assert [r[0] for r in trackers(conn, 0)] == ["TV"]
```

- [ ] Test, fail, implement, pass, commit

### Task 16: Guest Wi-Fi code

**Files:** `web/extras.py`, `templates/guest.html`, `tests/test_guest.py`

**Produces:** `wifi_payload(ssid: str, password: str) -> str`, escaping `\ ; , : "` with a backslash; `GET/POST /guest` (manager) showing a `segno` SVG.

```python
def test_wifi_payload_escapes():
    assert wifi_payload("Home;Guest", "a:b") == "WIFI:T:WPA;S:Home\\;Guest;P:a\\:b;;"
```

- [ ] Test, fail, implement, pass, commit
- [ ] Run all tests, run the demo, screenshot the new pages at both widths, send them to the user, push
