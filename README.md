# MailDesk — SMTP / IMAP Email Client

A Python desktop email client built for **Computer Networks (00207N) — Fall 2026, Alexandria National University (Faculty of Computing and Data Science)**. It sends mail over SMTP, fetches the newest message over IMAP, reports every operation to a small local TCP notification server, and was analysed end-to-end with Wireshark captures and performance measurements.

The GUI is a modern CustomTkinter console: every real protocol step is shown live in an execution pipeline, with animated packet flow in the header banner, live logs, connection status, and application-layer metrics.

![MailDesk during an SMTP operation: animated client → TLS → server flow, execution pipeline, connection choices, and live logs](assets/screenshots/maildesk-running.png)

## Features

- **Send email (SMTP)** — STARTTLS on port 587 or implicit TLS on port 465, AUTH LOGIN, standards-based MIME message (UTF-8 plain-text body, `Date` header).
- **Fetch latest email (IMAP)** — implicit TLS on port 993 (default) or STARTTLS on port 143 for servers that offer it; `LOGIN → SELECT INBOX → SEARCH ALL → FETCH (RFC822)`, with `decode_header` handling for non-ASCII subjects/senders.
- **Connection choices in the UI** — SMTP and IMAP connection/security + port are dropdowns in the Account card (`STARTTLS (587)` / `Implicit TLS (465)` and `SSL/TLS implicit (993)` / `STARTTLS (143)`), so the transport is chosen explicitly before sending. The numeric port is never hand-typed in normal use.
- **Animated flow banner** — while an operation runs, packet dots travel Email Client → TLS → Mail Server and the node matching the current protocol stage pulses; it turns green after success and red on failure. When idle, the animation stops.
- **Execution pipeline** — each operation renders its real steps (connect, TLS upgrade, login, MIME build, `MAIL FROM`/`RCPT TO`/`DATA`, notification `ACK`, …) with pending/running/done/failed/skipped states, timestamps, and per-step details.
- **Live logs + metrics** — timestamped INFO/SUCCESS/WARN/ERROR logs (also mirrored in the panel's Live Logs), plus duration, payload size, and application-layer call/byte **estimates** from `NetworkMetrics`. These are explicitly *not* Wireshark packet counts.
- **Local TCP notification server** — after every send/fetch the client connects to `127.0.0.1:9999`, delivers one status line, and reads the server's `ACK`. The GUI probes the port on startup, can ping the server, and auto-starts `notification_server.py` if needed (it only ever stops a server process it started itself).
- **Saved Ethereal accounts picker** — disposable test accounts created in the app are stored in local `identities.json`; pick any saved account from the dropdown to fill sender, password, and server fields instantly. That file is git-ignored and never published (see [identities.example.json](identities.example.json) for the shape).
- **Auto-check inbox** — optional background IMAP check every 30/60/120 seconds with a live countdown. The first successful fetch records a baseline message ID, so push notifications (via Plyer, if installed) fire only for genuinely new mail.
- **Settings** — server hosts, connection choices, theme (Light/Dark/System), and auto-check interval persist locally in `settings.json` (git-ignored). Credentials are never written to settings.
- **Wireshark evidence** — original SMTP/IMAP/notification captures and the full technical report are in [`docs/`](docs/).

![MailDesk compose page at startup: saved-account picker (70 local accounts), SMTP/IMAP connection dropdowns, animated flow banner, execution pipeline, and pinned action buttons](assets/screenshots/maildesk-compose-dark.png)

![Inbox viewer showing the latest fetched message, its Message ID, decoded body, and the auto-check card](assets/screenshots/maildesk-inbox-dark.png)

## Demo video

▶ **[Watch the full GUI tour (MP4, 2m10s, with audio)](assets/maildesk-gui-demo.mp4)** — a real screen recording of the app being used end-to-end (mouse and keyboard): opening the saved-accounts list, choosing SMTP/IMAP connections and ports, generating Ethereal test accounts, typing an email, **Send & verify** with the animated client → TLS → server flow and live execution pipeline, then the Inbox, Activity, Settings/theme pages, notification-server ping, and a standalone Fetch.

## Quick start

### Requirements

- Python 3.10+ (developed and tested on Python 3.11.9 / Windows 11; Tkinter ships with CPython)
- Internet access for the Ethereal test service

### Install

```bash
git clone <repository-url>
cd maildesk-email-client
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate
pip install -r requirements.txt
```

### Run

```bash
python email_client_gui.py
```

On Windows you can also double-click **`run_app.bat`** (it prefers `.venv\Scripts\python.exe` when present).

The notification server is optional to start manually — the GUI starts it automatically when needed:

```bash
python notification_server.py   # listens on 127.0.0.1:9999, prints each message, replies ACK
```

## How to use

1. **Get a test account.** Click **Generate 2 Ethereal test accounts** (top of Quick actions after scrolling the Compose page), or pick one you saved earlier from **Saved Ethereal account (local)**. Ethereal accounts are disposable and meant only for testing — its credentials are stored unencrypted in local `identities.json`, which is why that file is excluded from Git.
2. **Choose connections.** In the Account card, pick the SMTP connection (`STARTTLS (587)` default, or `Implicit TLS (465)`) and IMAP connection (`SSL/TLS implicit (993)` default). Hosts default to `smtp.ethereal.email` / `imap.ethereal.email` and can be edited for other servers.
3. **Compose.** Fill recipient, subject, and message (`Ctrl+Enter` sends; **Clear** empties the compose fields only).
4. **Watch it happen.** **Send email**, **Fetch latest**, or **Send & verify** (send, then fetch the newest message back from the sender's inbox). The pipeline, live logs, stats, and sidebar connection dots update step by step; buttons lock while an operation runs so requests cannot overlap.
5. **Read the result** in the Inbox viewer (subject, from, date, Message ID, plain-text body, plus the real INBOX message count badge from IMAP `SEARCH`).
6. **Optional auto-check.** In the Inbox page, enable auto-check and pick 30/60/120 s. A countdown shows the next check; cycles are skipped (and logged) if a manual operation is running.

> **Testing note:** Ethereal does not deliver mail to the real recipient. It captures outgoing messages in the sender's own mailbox, so you send to any address and then fetch from the sender account to read the captured message back. Ethereal IMAP works on 993; its port 143 does not answer (observed timeout), so keep IMAP on `SSL/TLS implicit (993)` for Ethereal.

## Default server settings

| Service | Host (default) | Choices in UI | Security |
|---|---|---|---|
| SMTP (send) | `smtp.ethereal.email` | `STARTTLS (587)`, `Implicit TLS (465)` | STARTTLS upgrade after EHLO, or implicit TLS |
| IMAP (receive) | `imap.ethereal.email` | `SSL/TLS implicit (993)`, `STARTTLS (143)` | Implicit TLS by default; STARTTLS where offered |
| Notification (local) | `127.0.0.1` | fixed port `9999` | Plain TCP, loopback only |

## Project structure

```
maildesk-email-client/
├── email_client_gui.py          # Backend (SMTP/IMAP/TCP/Ethereal/metrics) + CustomTkinter GUI
├── notification_server.py       # Local TCP notification server (127.0.0.1:9999)
├── requirements.txt
├── run_app.bat                  # Windows launcher (prefers .venv)
├── identities.example.json      # Shape of local account storage (no real credentials)
├── LICENSE
├── assets/
│   └── screenshots/             # Real GUI screenshots from live runs
├── docs/
│   ├── Email_Client_Technical_Report.pdf
│   └── captures/                # SMTP / IMAP / TCP-notification .pcapng captures
└── tests/
    └── test_offline.py          # Offline tests (no Ethereal/network)
```

Local-only files (git-ignored): `identities.json` (test-account passwords, unencrypted), `settings.json` (UI settings), TLS key logs, and the decrypted-capture folder.

## Technologies

- **Python 3.11** — `smtplib`, `imaplib`, `email`, `ssl`, `socket`, `threading`, `queue`, `subprocess`, `tkinter`
- **CustomTkinter 5.2.2** — GUI (dark/light/system themes)
- **requests** — only for creating Ethereal test accounts (`POST https://api.nodemailer.com/user`)
- **plyer** (optional) — Windows toast notifications for genuinely new mail
- **Ethereal Email** — disposable SMTP/IMAP test service (no real mail delivery)
- **Wireshark** — packet capture and performance analysis (see report)

## Wireshark results (from the technical report)

Conversation durations and frame counts from the captures in `docs/captures/` (throughput = bytes ÷ time, dominated by TCP/TLS setup for these short transfers):

| Operation | Time (s) | Packets | Bytes | Throughput |
|---|---:|---:|---:|---:|
| SMTP send (587 + STARTTLS) | 2.088 | 37 | 10,703 | ≈ 5,126 B/s |
| IMAP fetch (993, implicit TLS) | 2.009 | 41 | 11,503 | ≈ 5,726 B/s |
| TCP notification (9999, loopback, plain) | 0.0239 | 11 | 539 | ≈ 22,550 B/s |

Key observations: SMTP shows a short plaintext greeting + EHLO + `STARTTLS`, then encrypted records; IMAP on 993 is TLS-encrypted from the first byte (only the SNI hostname is readable); the notification message is fully readable because it never leaves loopback. Full packet-by-packet analysis, including a decrypted-TLS appendix for the project's own test accounts, is in [`docs/Email_Client_Technical_Report.pdf`](docs/Email_Client_Technical_Report.pdf). The decrypted capture and its TLS key log are intentionally **not** published — session secrets must never be committed.

## Tests

Offline tests cover MIME body extraction, nested IMAP payload metrics, port/connection validation, settings round-trip, unsupported-port handling without network access, Ethereal account creation against a fake API, and a real loopback notification round-trip:

```bash
python tests/test_offline.py
# or, if pytest is installed:
python -m pytest tests/
```

Live Ethereal send/fetch was verified during development (account generation, SMTP STARTTLS + implicit TLS, IMAP SSL fetch of the captured message, and notification `ACK`s), but it is not part of the automated offline suite.

## Security notes

- `identities.json` stores Ethereal passwords **unencrypted**. Only use disposable test credentials, and never commit this file (it is git-ignored; the published example contains placeholders only).
- `MAILMIND_SSLKEYLOG` is unset by default. Setting it exports TLS session secrets so Wireshark can decrypt *your own* captures — useful for coursework analysis, but the key log must never be shared or committed.
- The notification channel is plain TCP on loopback only and carries status strings, never credentials or message content.

## Known limitations

- Fetching reads the **newest INBOX message only** (the assignment scope); there is no folder browsing, multi-message listing, search, or delete/mark-read.
- Message bodies are **plain text only**: the first non-attachment `text/plain` part is extracted. HTML-only mail shows an empty body, and attachments are not sent or saved.
- No email operation runs at startup; connection dots honestly report "Not tested" until a real operation succeeds in the current session. The notification dot reflects a local TCP probe.
- Auto-check uses the account fields as they were when it was enabled; re-toggle it after changing accounts. Interval changes apply from the next cycle.

## Team (Computer Networks 00207N — Fall 2026)

| Member | Student ID |
|---|---|
| Youssef Reda Hashim | 2405746 |
| Ziad Mohamed | 2405798 |
| Ahmed Tarek | 2405827 |

Instructors: Dr. Mohamed Rezk & Dr. Ahmed Eltrass. Teaching assistants: Eng. Ahmed Ashraf, Eng. Miar Mamdouh, Eng. Salma Magdy.

## License

MIT — see [LICENSE](LICENSE).
