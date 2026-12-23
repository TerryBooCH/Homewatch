# Homewatch design

Date: 2026-12-23. Status: approved by the household owner, including stages 2 and 3.

## Intent

A home network watcher for one household. Everyone at home is watched and everyone
knows it. It answers: what is on our network, is anything unknown, which sites are
being visited, and is the internet working properly.

## Goals, stage 1

1. List devices, let a manager name them and say who uses each one.
2. Alert when an unknown device appears.
3. Show sites visited per device, and roughly how long each device was online.
4. Show speed history and an outage log.
5. "My activity" page: each person sees what is recorded about their device.

## Goals, stage 2: protect the home

6. Block known scam and malware sites.
7. Block ads and trackers.
8. Bedtime and focus hours on chosen devices.
9. "Please unblock" request from "My activity"; a manager approves or declines.

## Goals, stage 3: useful to everyone

10. Weekly summary: outages, speed, new devices, blocked threats.
11. "Is it just me?" page: whether the home internet is up, open to everyone.
12. Provider report: speed and outage history, printable.
13. Tracker report: which gadgets keep contacting tracking companies.
14. Guest Wi-Fi QR code.

## Not included

- Search words, page contents, messages or passwords. No traffic interception.
- Data use per device. It depends on the router, which is not yet known. It can be
  added later if the router reports it.
- Access from outside the home.

## Anti-goals

- No hidden or covert mode. Anything recorded about a person is visible to them.
- Homewatch failing must not be hard to recover from: switching the router's
  settings back restores the internet.

## Constraints

- Router brand and model unknown. No always-on computer chosen yet.
- Development happens without access to the home network, so the app must run fully
  on made-up data ("demo mode").

## Approaches

| Approach | Trade-off |
|---|---|
| A. Always-on computer answers website-address lookups (DNS) for the house | Simple and easy to undo. No data use per device. |
| B. Computer sits between router and devices | Sees data use. Harder to set up; if it stops, so does the internet. |
| C. Read only what the router records | Depends entirely on the router; often very little. |

**Chosen: A** (picked by the household owner), for simplicity and easy recovery.

## How it works

Builder's calls, open to correction:

- **Lookups:** AdGuard Home (existing free DNS server) answers them. Homewatch reads
  its query log. This avoids writing our own DNS server, and allows blocking later.
- **Devices:** Homewatch scans the local network about once a minute and identifies
  devices by hardware (MAC) address, with the maker's name where known.
- **Internet health:** every minute, ping the router and try two independent
  internet services. An outage is logged when both services fail twice in a row,
  marked as home network (router unreachable) or provider. Speed test a few times a
  day with a service that does not publish results (frequency adjustable), plus
  "Test now". Time when Homewatch is off shows as a gap, not an outage.
- **App:** Python, with a local SQLite database and a web page served on the home
  network. Runs on a Raspberry Pi or an old PC with Linux.
- **Sources are swappable:** demo data and real data feed the same screens.

## Screens

Calm and plain. What needs attention comes first. Green means normal, orange means
look here, and the text says it too. Works on a phone and a computer.

- **Home (managers):** new-device alert (only when there is one) with "Name it" and
  "Not ours"; devices online, speed, outages; device list; selected device's sites;
  7-day speed chart.
- **Device (managers):** name, owner, online time, sites by day.
- **My activity (everyone):** recognises the device you open it from, so no sign-in.
  Lists what is and is not recorded, today's sites, who can see it, and for how long.
- **Is it just me? (everyone):** internet up or down, no sign-in.
- **Blocking, Reports, Guest code (managers).**
- **Sign in:** managers only.

"Not ours" marks the device as unrecognised and tells the manager to change the Wi-Fi
password. It does not block the device.

## Who sees what

- One or two household **managers** sign in with a password and see all devices.
- Everyone else sees only the device they are using, on "My activity".
- Sites are kept only for devices a manager has assigned to a household member.
  Guest and unnamed devices appear in the device list, with no site history.
- Managers can see all assigned devices, including each other's.
- A device used by several people is marked **shared**: its history is visible to
  whoever uses it, and the page says it is shared.
- A device with a new hardware address starts with no history. A manager can link
  it to the old one.
- The household tells its members about Homewatch; "My activity" states what is
  recorded. There is no separate consent screen.
- Homewatch deletes records after 30 days. AdGuard Home's own log, which covers
  every device, is kept for 24 hours and only managers have its password.

## Stage 2 and 3 behaviour

Builder's calls, open to correction:

- **Blocking** is done through AdGuard Home (block lists and per-device rules). Only
  managers change it. Scam, malware, ad and tracker blocking are on/off switches.
- **Bedtime and focus hours** block all website lookups for chosen devices on a
  schedule.
- **Nothing hidden:** "My activity" shows the rules that apply to the device and
  what was blocked.
- **Unblock requests** name a site; approval allows it for that device.
- **Weekly summary** appears on the home screen, and on Telegram if connected. It
  counts events and lists no one's sites.
- **Provider report** compares results with the plan speed a manager enters.
- **Tracker report** covers devices marked as household **gadgets** (a TV, a
  speaker), which are kept like assigned devices.
- **Guest code:** a manager enters the guest network's name and password, and
  Homewatch shows a QR code to managers.
- **Demo mode** shows all of these on made-up data and changes nothing on a network.

## Alerts

Shown on the home screen. Optionally also sent to a manager's phone through a
Telegram bot, carrying only the device's maker or name and the time.

## If the Homewatch computer stops

Browsing stops until it restarts or the router's DNS setting is switched back. There
is no fallback server, because lookups sent to it would go unrecorded. The setup
guide explains how to switch back, and the app shows gaps in its records.

## Limits to tell the household

- A device using a VPN, private DNS or iCloud Private Relay will not show its sites.
- Blocking works on website lookups; a VPN or private DNS gets around it.
- Sites are address lookups: background app traffic appears too, and "time online"
  is an estimate.
- Phones that change their hardware address may show up as new devices.
- Devices must receive the Homewatch computer as their DNS server directly. If the
  router cannot do that (or also hands out its own IPv6 DNS), the setup needs
  adjusting, such as letting AdGuard Home assign addresses (DHCP).

## Left to the builder

Web framework, page layout details, database schema, scan and speed-test tools.
