# wifiAUdit

![wifiAUdit](assets/social-preview.png)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/GAUSS-TPAC/wifiAudit)](https://github.com/GAUSS-TPAC/wifiAudit/releases)
![Python](https://img.shields.io/badge/Python-Flask-3776ab)
![Scope](https://img.shields.io/badge/scope-your%20own%20network-e34c26)
![Local only](https://img.shields.io/badge/binds-127.0.0.1-2ea44f)

A small local web tool to check whether **your own** Wi-Fi network resists a standard offline password-strength test. It is a learning and self-assessment aid: run it against a network you own, see whether a weak passphrase would be recovered, and strengthen it if so.

## ⚠️ Authorized use only

This tool is for auditing **a network you own or are explicitly authorized to test**. Testing networks you do not control is illegal in most countries. The UI requires you to confirm ownership before acting on a target, and the backend binds to `127.0.0.1` only — there is no remote access.

Use it to answer one question about your own box: *is my Wi-Fi passphrase strong enough?* If the tool recovers it from a wordlist, change it for a longer, random one.

## What it does

- Lists your wireless interfaces and nearby networks.
- Passively assesses **your own** access point and tells you whether a weak passphrase would hold up against a wordlist.
- Reports the result in a simple web page, with clear status messages at each step.
- Relies on the standard, well-known Linux wireless-tooling suite; checks at startup (`/api/health`) which tools are present and refuses to run without them.

It performs **passive** assessment only — no deauthentication or disruption of other devices.

## Requirements

- Linux with a wireless adapter that supports monitor mode.
- Root (for monitor mode): `sudo python3 backend.py`.
- The standard aircrack-style wireless tools in `PATH` (listed in `wifiaudit/config.py`). `/api/health` reports any that are missing.

## Run

```bash
git clone https://github.com/GAUSS-TPAC/wifiAudit.git && cd wifiAudit
sudo python3 backend.py
```

Open http://127.0.0.1:5000, confirm you own the network you select, and follow the steps.

## Design

The backend is a thin Flask layer; all logic lives in a small package:

| File | Responsibility |
|---|---|
| `config.py` | Tunable constants (paths, host/port, durations, required tools) |
| `system.py` | System calls (interfaces, monitor mode, channel) |
| `operations.py` | Scan, capture, offline test |
| `state.py` | Thread-safe job state |
| `routes.py` | HTTP endpoints — validate, delegate, format; no business logic |

Everything configurable lives in `config.py`, and the HTTP layer stays free of business logic, so the tool is easy to read and adjust.

## License

[MIT](LICENSE) © GAUSS-TPAC. Provided for education and authorized self-assessment. The author is not responsible for misuse.
