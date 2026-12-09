# JellyPhish

A modification of [Gophish](https://getgophish.com), the open-source phishing
framework, focused on scoping authorized simulations to their real audience and
hardening the campaign infrastructure against automated inspection.

---

## Disclaimer

JellyPhish is a security-testing tool. Use it only for **authorized**
engagements where you have explicit permission to run a simulated phishing
campaign against the target organization. Misuse of this software — or of any
phishing toolkit — may violate law. You are solely responsible for your use.

---

## What it changes vs. Gophish

Gophish records a "click" whenever anything fetches a link. JellyPhish
separates **human** activity from **automated** traffic and keeps the campaign
scoped to the audience you are actually authorized to test.

### Scoping

| Module | Purpose |
|---|---|
| `netscope` | Serve live content only to allowlisted CIDR ranges; everything else gets a benign response. |
| `geoscope` | Serve live content only to allowlisted countries (MaxMind GeoLite2); the geographic counterpart of `netscope`. |
| `authz` | Engagement authorization gate (in-scope domains, time window) plus a process-wide kill switch. |

### Bot / sandbox detection

| Module | Purpose |
|---|---|
| `botfilter` | Classify requests as scanner/sandbox vs. human by User-Agent. |
| `classify` | Score how bot-like a request is across many signals (header coherence, client hints, Sec-Fetch, TLS/JA3). |
| `scannerid` | Post-hoc labeling of recorded events by scanner vendor/tool (in-app port of JellyReporter's `detect.py`). |
| `replayguard` | Opt-in one-time-link protection so re-scans and shared URLs do not re-expose content or inflate metrics. |

### Content protection

| Module | Purpose |
|---|---|
| `interstitial` | "Checking your browser…" challenge that only reveals content to an interactive browser. |
| `webobf` | Obfuscate rendered landing-page HTML so static analyzers cannot read phishing content from the raw response. |
| `tlsprofile` | Shape the HTTPS listener's JA3S fingerprint to resemble a chosen server profile. |
| `phishurl` | Signed, opaque recipient tokens instead of guessable `?rid=` parameters. |
| `scenario` | Multi-stage landing flows (sign-in → verify → MFA → done) as a testable state machine. |

### AiTM (Evilginx) integration

| Module | Purpose |
|---|---|
| `evilginx` | Generate and parse the encrypted lure parameters used by an Evilginx AiTM campaign. |

### Reporting & audit

| Module | Purpose |
|---|---|
| `report` | In-app XLSX campaign reports — statistics, per-recipient results, submitted data, automation breakdown, stage funnel. |
| `audit` | Append-only, hash-chained JSON log of security-relevant actions. |
| `webhook` | Signed outgoing webhooks for campaign events. |

### Statistics

* Fixed statistics in the dashboard and campaign views — the numbers now reflect
  unique events actually stored in the Gophish database.
* New **"Activity Detected"** statistic that counts genuine human interaction,
  useful when sandboxes fetch a page without a real browser.

---

## Build

Refer to the upstream [Gophish documentation](https://docs.getgophish.com/user-guide/)
for the standard build steps. JellyPhish builds like Gophish:

```sh
go build
```

The admin UI assets are pre-built in `static/`; see the Gophish docs if you need
to rebuild them from source.

## JellyReporter

`JellyReporter/` is the standalone Python reporting companion. The same
reporting logic is also available in-app via the `report` module.

---

## License

Gophish — Open-Source Phishing Framework. The MIT License (MIT).

Copyright (c) 2013–2020 Jordan Wright

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN
AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
