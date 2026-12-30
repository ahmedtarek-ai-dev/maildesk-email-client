"""MailDesk — SMTP/IMAP email client with a modern CustomTkinter GUI.

Original academic functionality is preserved: SMTP sending (STARTTLS on
587 / implicit TLS on 465), IMAP fetching of the latest message, a local
TCP notification server on 127.0.0.1:9999, temporary Ethereal test
accounts, application-layer metrics, optional Plyer push notifications,
and a 60-second auto-check baseline (configurable to 30/60/120 s).

No email operation runs on import or application startup. Temporary
Ethereal accounts are optional and are stored locally in
identities.json (unencrypted — use only disposable test credentials).
Set MAILMIND_SSLKEYLOG only while capturing your own test traffic in
Wireshark; leave it unset in normal use.

The backend functions accept an optional ``on_step(step, status, detail)``
callback so the GUI can display every real protocol step. The callback
is ``None`` by default, so the original API keeps working unchanged.
"""
import email
import imaplib
import json
import os
import queue
import re
import smtplib
import socket
import ssl
import subprocess
import sys
import threading
import time
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formatdate
from pathlib import Path
import tkinter as tk
from tkinter import filedialog

try:
    import requests
except ImportError:
    requests = None

try:
    from plyer import notification as plyer_notification
except ImportError:
    plyer_notification = None

try:
    import customtkinter as ctk
except ImportError as exc:  # pragma: no cover - friendly CLI message
    raise SystemExit(
        "CustomTkinter is required for the GUI.\n"
        "Install it with: python -m pip install -r requirements.txt"
    ) from exc

DEFAULT_SMTP_HOST = "smtp.ethereal.email"
DEFAULT_SMTP_PORT = 587
DEFAULT_IMAP_HOST = "imap.ethereal.email"
DEFAULT_IMAP_PORT = 993
NOTIFY_HOST = "127.0.0.1"
NOTIFY_PORT = 9999
IDENTITIES_FILE = Path(__file__).with_name("identities.json")
SETTINGS_FILE = Path(__file__).with_name("settings.json")
POLL_CHOICES = (30, 60, 120)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+$")


def _emit(on_step, step, status, detail=""):
    """Report one protocol step to the optional GUI callback."""
    if on_step is None:
        return
    try:
        on_step(step, status, str(detail))
    except Exception:
        pass  # A display callback must never break a network operation.


def _validate_port(value, name="Port"):
    """Return ``value`` as a valid TCP port int, or raise ValueError."""
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be a number (got {value!r}).") from None
    if not 1 <= port <= 65535:
        raise ValueError(f"{name} must be between 1 and 65535 (got {port}).")
    return port


def is_plausible_email(value):
    """Very small sanity check used by the GUI (not a full RFC validator)."""
    return bool(_EMAIL_RE.match(str(value or "").strip()))


def load_settings(path=SETTINGS_FILE):
    """Load local UI settings, falling back to safe defaults."""
    settings = {
        "smtp_host": DEFAULT_SMTP_HOST,
        "smtp_port": DEFAULT_SMTP_PORT,
        "imap_host": DEFAULT_IMAP_HOST,
        "imap_port": DEFAULT_IMAP_PORT,
        "poll_seconds": 60,
        "theme": "Dark",
    }
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return settings
    if not isinstance(data, dict):
        return settings
    for key in ("smtp_host", "imap_host"):
        if isinstance(data.get(key), str) and data[key].strip():
            settings[key] = data[key].strip()
    for key in ("smtp_port", "imap_port"):
        try:
            settings[key] = _validate_port(data.get(key), key)
        except ValueError:
            pass
    if data.get("poll_seconds") in POLL_CHOICES:
        settings["poll_seconds"] = data["poll_seconds"]
    if str(data.get("theme", "")).title() in ("Light", "Dark", "System"):
        settings["theme"] = str(data["theme"]).title()
    return settings


def save_settings(settings, path=SETTINGS_FILE):
    """Persist local UI settings (never credentials)."""
    Path(path).write_text(json.dumps(settings, indent=2), encoding="utf-8")


def _ssl_context():
    """Default verified TLS context; optionally export session keys for Wireshark.

    Set the MAILMIND_SSLKEYLOG environment variable to a writable file path
    only while capturing traffic for analysis, so Wireshark can decrypt the
    SMTP/IMAP dialogue of your own test accounts. Leave it unset in normal use.
    """
    context = ssl.create_default_context()
    keylog = os.environ.get("MAILMIND_SSLKEYLOG", "").strip()
    if keylog:
        try:
            context.keylog_filename = keylog
        except Exception:
            pass
    return context


class NetworkMetrics:
    """Application-layer estimates, NOT Wireshark TCP/TLS packet counts."""
    def __init__(self):
        self.start = time.perf_counter()
        self.packets = 0
        self.bytes = 0

    def record(self, data):
        # Estimate calls/data observed by this Python application only.
        # IMAP replies arrive as lists/tuples of byte strings, so measure
        # nested payloads recursively instead of counting container items.
        self.packets += 1
        self.bytes += self._measure(data)

    @staticmethod
    def _measure(data):
        if data is None:
            return 0
        if isinstance(data, str):
            return len(data.encode("utf-8", errors="replace"))
        if isinstance(data, (bytes, bytearray)):
            return len(data)
        if isinstance(data, (list, tuple)):
            return sum(NetworkMetrics._measure(item) for item in data)
        return len(str(data).encode("utf-8", errors="replace"))

    def finish(self, ok, message=""):
        return {
            "ok": bool(ok),
            "time_s": round(time.perf_counter() - self.start, 4),
            "packets_est": self.packets,
            "bytes_est": self.bytes,
            "message": message,
        }


def probe_notification_server(host=NOTIFY_HOST, port=NOTIFY_PORT, timeout=0.4):
    """True if something accepts a TCP connection on the notify address.

    This is a connect-and-close probe with no payload. It runs no email
    operation and the notification server handles the empty connection.
    """
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def send_notification(message, host=NOTIFY_HOST, port=NOTIFY_PORT,
                      timeout=2, on_step=None):
    """Open a TCP connection, send one notification, read ACK, then close."""
    _emit(on_step, "notify", "running", f"TCP connect to {host}:{port}")
    try:
        payload = (str(message).strip() + "\n").encode("utf-8")
        with socket.create_connection((host, int(port)), timeout=timeout) as sock:
            sock.sendall(payload)                 # TCP client sends notification text.
            reply = sock.recv(1024)                # Read server acknowledgement.
        ack = reply.decode(errors="replace").strip()
        _emit(on_step, "notify", "done", f"Server replied: {ack or '(empty)'}")
        print(f"Notification server ACK: {reply.decode(errors='replace')}")
        return True
    except OSError as exc:
        _emit(on_step, "notify", "failed", str(exc))
        print(f"Notification delivery failed: {exc}")
        return False


def ensure_notification_server(host=NOTIFY_HOST, port=NOTIFY_PORT):
    """Use an existing server, or launch notification_server.py as a fallback."""
    try:
        with socket.create_connection((host, int(port)), timeout=0.4):
            return None
    except OSError:
        pass

    server_script = Path(__file__).with_name("notification_server.py")
    if not server_script.exists():
        print(f"Notification server script not found: {server_script}")
        return None
    try:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
        process = subprocess.Popen(
            [sys.executable, str(server_script)],
            cwd=str(server_script.parent),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
        # Give the child process a short time to bind its local TCP port.
        for _ in range(15):
            time.sleep(0.15)
            try:
                with socket.create_connection((host, int(port)), timeout=0.25):
                    print("Started local notification server from the application.")
                    return process
            except OSError:
                if process.poll() is not None:
                    break
        print("Could not start the local notification server.")
        if process.poll() is None:
            process.terminate()
        return None
    except Exception as exc:
        print(f"Notification server startup error: {exc}")
        return None


def send_email(sender_email, password, recipient_email, subject, body,
               smtp_host=DEFAULT_SMTP_HOST, smtp_port=DEFAULT_SMTP_PORT,
               notify=True, on_step=None):
    """Send MIME email via SMTP_SSL (465) or SMTP + STARTTLS (587)."""
    metrics = NetworkMetrics()
    client = None
    stage = "smtp_connect"
    _emit(on_step, "smtp_connect", "running", f"TCP connect to {smtp_host}:{smtp_port}")
    try:
        port = int(smtp_port)
        if port == 465:
            # Implicit TLS starts immediately when the SMTP socket is created.
            client = smtplib.SMTP_SSL(
                smtp_host, port, timeout=20, context=_ssl_context()
            )
            _emit(on_step, "smtp_connect", "done", "TCP connection established")
            _emit(on_step, "smtp_tls", "done", "Implicit TLS active (port 465)")
        elif port == 587:
            client = smtplib.SMTP(smtp_host, port, timeout=20)
            _emit(on_step, "smtp_connect", "done", "TCP connection established")
            stage = "smtp_tls"
            _emit(on_step, "smtp_tls", "running", "EHLO, then STARTTLS upgrade")
            client.ehlo()
            # Upgrade the SMTP TCP connection to TLS before authenticating.
            client.starttls(context=_ssl_context())
            client.ehlo()
            _emit(on_step, "smtp_tls", "done", "STARTTLS upgrade + second EHLO complete")
        else:
            raise ValueError("Supported SMTP ports are 465 (SMTP_SSL) and 587 (STARTTLS).")

        stage = "smtp_login"
        _emit(on_step, "smtp_login", "running", f"LOGIN as {sender_email}")
        code, reply = client.login(sender_email, password)
        metrics.record(reply)
        if code >= 400:
            raise smtplib.SMTPAuthenticationError(code, reply)
        _emit(on_step, "smtp_login", "done", f"{code} authentication successful")

        stage = "mime_build"
        _emit(on_step, "mime_build", "running", "Building multipart UTF-8 message")
        # Build a standards-based MIME multipart message with a UTF-8 text body.
        message = MIMEMultipart()
        message["From"] = sender_email
        message["To"] = recipient_email
        message["Subject"] = subject
        message["Date"] = formatdate(localtime=True)
        message.attach(MIMEText(body, "plain", "utf-8"))
        wire_size = len(message.as_bytes())
        metrics.record(message.as_bytes())
        _emit(on_step, "mime_build", "done", f"{wire_size} MIME bytes")

        stage = "smtp_transmit"
        _emit(on_step, "smtp_transmit", "running",
              f"MAIL FROM {_email_only(sender_email)} -> RCPT TO {_email_only(recipient_email)}, then DATA")
        refused = client.sendmail(sender_email, [recipient_email], message.as_string())
        metrics.record(message.as_string())
        if refused:
            raise RuntimeError(f"SMTP server refused recipient(s): {refused}")
        _emit(on_step, "smtp_transmit", "done", "Server accepted the message (250)")

        result = metrics.finish(True, f"Email sent successfully ({wire_size} MIME bytes).")
        result["wire_size"] = wire_size
        print(result["message"])
        if notify:
            send_notification("Email Sent Successfully", on_step=on_step)
        else:
            _emit(on_step, "notify", "skipped", "Notifications disabled")
        return result
    except Exception as exc:
        _emit(on_step, stage, "failed", str(exc))
        result = metrics.finish(False, f"Email sending failed: {exc}")
        result["wire_size"] = 0
        print(result["message"])
        if notify:
            send_notification("Email Sending Failed", on_step=on_step)
        else:
            _emit(on_step, "notify", "skipped", "Notifications disabled")
        return result
    finally:
        if client is not None:
            try:
                client.quit()
            except Exception:
                try:
                    client.close()
                except Exception as close_exc:
                    print(f"SMTP cleanup warning: {close_exc}")


def _email_only(value):
    """Best-effort bare address for display in step details."""
    text = str(value or "")
    match = re.search(r"[\w\.\-+]+@[\w\.\-]+", text)
    return match.group(0) if match else text


def _decode_part(part):
    payload = part.get_payload(decode=True)
    if payload is None:
        return ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")


def extract_message_body(message):
    if message.is_multipart():
        for part in message.walk():
            if part.get_content_type() == "text/plain" and "attachment" not in str(
                    part.get("Content-Disposition", "")).lower():
                return _decode_part(part)
        return ""
    return _decode_part(message)


def receive_latest_email(email_address, password, imap_host=DEFAULT_IMAP_HOST,
                         imap_port=DEFAULT_IMAP_PORT, mailbox="INBOX", notify=True,
                         on_step=None):
    """LOGIN, SELECT, SEARCH, FETCH and decode the latest message with message_from_bytes."""
    metrics = NetworkMetrics()
    client = None
    stage = "imap_connect"
    try:
        imap_port_int = int(imap_port)
    except (TypeError, ValueError):
        imap_port_int = None
    _emit(on_step, "imap_connect", "running",
          f"IMAP to {imap_host}:{imap_port} "
          f"({'STARTTLS' if imap_port_int == 143 else 'implicit TLS'})")
    try:
        if imap_port_int == 993:
            client = imaplib.IMAP4_SSL(imap_host, imap_port_int,
                                       ssl_context=_ssl_context(), timeout=20)
            _emit(on_step, "imap_connect", "done", "Implicit TLS connection established")
        elif imap_port_int == 143:
            client = imaplib.IMAP4(imap_host, imap_port_int, timeout=20)
            client.starttls(ssl_context=_ssl_context())
            _emit(on_step, "imap_connect", "done", "STARTTLS upgrade complete")
        else:
            raise ValueError("Supported IMAP ports are 993 (implicit TLS) and 143 (STARTTLS).")

        stage = "imap_login"
        _emit(on_step, "imap_login", "running", f"LOGIN as {email_address}")
        typ, data = client.login(email_address, password)
        if typ != "OK":
            raise RuntimeError(f"IMAP LOGIN failed: {data!r}")
        metrics.record(data)
        _emit(on_step, "imap_login", "done", "Logged in")

        stage = "imap_select"
        _emit(on_step, "imap_select", "running", f"SELECT {mailbox}")
        # SELECT chooses the mailbox; check the server's status before continuing.
        typ, data = client.select(mailbox)
        if typ != "OK":
            raise RuntimeError(f"IMAP SELECT {mailbox!r} failed: {data!r}")
        metrics.record(data)
        _emit(on_step, "imap_select", "done", str(data[0].decode(errors="replace")) if data and data[0] else "Mailbox selected")

        stage = "imap_search"
        _emit(on_step, "imap_search", "running", "SEARCH ALL")
        # SEARCH ALL returns message sequence IDs in the selected mailbox.
        typ, data = client.search(None, "ALL")
        if typ != "OK":
            raise RuntimeError(f"IMAP SEARCH failed: {data!r}")
        metrics.record(data)

        ids = data[0].split() if data and data[0] else []
        _emit(on_step, "imap_search", "done", f"{len(ids)} message(s) in {mailbox}")

        if not ids:
            _emit(on_step, "imap_fetch", "skipped", "Inbox is empty")
            _emit(on_step, "imap_decode", "skipped", "Inbox is empty")
            result = metrics.finish(True, "Inbox Empty")
            result.update({"email": None, "message_id": None, "wire_size": 0,
                           "message_count": 0,
                           "push_status": "Not sent: inbox empty"})
            print("Inbox Empty")
            if notify:
                send_notification("Inbox Empty", on_step=on_step)
            else:
                _emit(on_step, "notify", "skipped", "Notifications disabled")
            return result

        latest_id = ids[-1]
        stage = "imap_fetch"
        _emit(on_step, "imap_fetch", "running", f"FETCH {latest_id.decode(errors='replace')} (RFC822)")
        typ, fetched = client.fetch(latest_id, "(RFC822)")
        if typ != "OK":
            raise RuntimeError(f"IMAP FETCH failed for message {latest_id!r}: {fetched!r}")
        metrics.record(fetched)

        raw_message = None
        for item in fetched:
            if isinstance(item, tuple) and len(item) > 1 and item[1]:
                raw_message = item[1]
                break
        if raw_message is None:
            _emit(on_step, "imap_fetch", "failed", "Empty FETCH payload")
            _emit(on_step, "imap_decode", "skipped", "No payload to decode")
            result = metrics.finish(True, "Inbox message could not be decoded (empty FETCH payload).")
            result.update({"email": None, "message_id": latest_id.decode(errors="replace"),
                           "wire_size": 0, "message_count": len(ids),
                           "push_status": "Not sent: no message payload"})
            print(result["message"])
            if notify:
                send_notification("Inbox Empty", on_step=on_step)
            else:
                _emit(on_step, "notify", "skipped", "Notifications disabled")
            return result
        _emit(on_step, "imap_fetch", "done", f"{len(raw_message)} raw RFC822 bytes")

        stage = "imap_decode"
        _emit(on_step, "imap_decode", "running",
              "decode_header for Subject/From + first text/plain part")
        # Parse the RFC822 bytes returned by IMAP FETCH.
        msg = email.message_from_bytes(raw_message)
        details = {
            "subject": str(email.header.make_header(email.header.decode_header(msg.get("Subject", "")))),
            "from": str(email.header.make_header(email.header.decode_header(msg.get("From", "")))),
            "date": msg.get("Date", ""),
            "body": extract_message_body(msg),
        }
        _emit(on_step, "imap_decode", "done",
              f"Subject decoded; body is {len(details['body'])} character(s)")

        result = metrics.finish(True, "Latest email fetched successfully.")
        result.update({"email": details, "message_id": latest_id.decode(errors="replace"),
                       "wire_size": len(raw_message), "message_count": len(ids),
                       "push_status": "Eligible for new-message notification"})
        print(result["message"])
        if notify:
            send_notification("Email Received Successfully", on_step=on_step)
        else:
            _emit(on_step, "notify", "skipped", "Notifications disabled")
        return result
    except Exception as exc:
        _emit(on_step, stage, "failed", str(exc))
        result = metrics.finish(False, f"Email receiving failed: {exc}")
        result.update({"email": None, "message_id": None, "wire_size": 0,
                       "message_count": None,
                       "push_status": f"Not sent: fetch failed ({exc})"})
        print(result["message"])
        if notify:
            send_notification("Email Receiving Failed", on_step=on_step)
        else:
            _emit(on_step, "notify", "skipped", "Notifications disabled")
        return result
    finally:
        if client is not None:
            try:
                client.logout()
            except Exception as exc:
                print(f"IMAP cleanup warning: {exc}")


def run_full_pipeline(sender_email, password, recipient_email, subject, body,
                      smtp_host=DEFAULT_SMTP_HOST, smtp_port=DEFAULT_SMTP_PORT,
                      imap_host=DEFAULT_IMAP_HOST, imap_port=DEFAULT_IMAP_PORT,
                      notify=True, on_step=None):
    """Send an email, then fetch the latest message from the sender's INBOX."""
    sent = send_email(sender_email, password, recipient_email, subject, body,
                      smtp_host, smtp_port, notify=notify, on_step=on_step)
    if not sent["ok"]:
        print("Pipeline stopped: SMTP send failed; IMAP fetch was not attempted.")
        return {"send": sent, "receive": None}
    received = receive_latest_email(sender_email, password, imap_host, imap_port,
                                    notify=notify, on_step=on_step)
    return {"send": sent, "receive": received}


def create_ethereal_account(on_step=None):
    """Create and locally save a disposable Ethereal test account."""
    if requests is None:
        _emit(on_step, "account_api", "failed", "requests is not installed")
        raise RuntimeError("Install requests first: python -m pip install requests")

    # Ethereal expects a JSON request body containing requestor and version.
    headers = {"Content-Type": "application/json"}
    api_key = os.environ.get("ETHEREAL_API_KEY", "").strip()
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    _emit(on_step, "account_api", "running", "POST https://api.nodemailer.com/user")
    try:
        response = requests.post(
            "https://api.nodemailer.com/user",
            json={"requestor": "email-client-python", "version": "1.0.0"},
            headers=headers,
            timeout=20,
        )
        response.raise_for_status()
        account = response.json()
    except requests.RequestException as exc:
        detail = ""
        if getattr(exc, "response", None) is not None:
            detail = f" | API response: {exc.response.text[:500]}"
        _emit(on_step, "account_api", "failed", f"{exc}{detail}")
        raise RuntimeError(f"Could not create Ethereal account: {exc}{detail}") from exc
    except ValueError as exc:
        _emit(on_step, "account_api", "failed", "Invalid JSON response")
        raise RuntimeError("Ethereal returned an invalid JSON response.") from exc

    if not isinstance(account, dict) or not account.get("user") or not account.get("pass"):
        _emit(on_step, "account_api", "failed", "Response had no credentials")
        raise RuntimeError(f"Ethereal response did not contain account credentials: {account!r}")
    _emit(on_step, "account_api", "done", f"Account created: {account.get('user')}")

    _emit(on_step, "account_save", "running",
          f"Appending to {IDENTITIES_FILE.name} (unencrypted, test only)")
    # Store temporary credentials locally. This file is not encrypted.
    records = []
    if IDENTITIES_FILE.exists():
        try:
            records = json.loads(IDENTITIES_FILE.read_text(encoding="utf-8"))
            if not isinstance(records, list):
                records = []
        except (OSError, json.JSONDecodeError):
            records = []

    records.append({
        "user": account.get("user"),
        "pass": account.get("pass"),
        "smtp_host": account.get("smtp", {}).get("host", DEFAULT_SMTP_HOST),
        "smtp_port": account.get("smtp", {}).get("port", DEFAULT_SMTP_PORT),
        "imap_host": account.get("imap", {}).get("host", DEFAULT_IMAP_HOST),
        "imap_port": account.get("imap", {}).get("port", DEFAULT_IMAP_PORT),
        "note": "Temporary Ethereal test account only; credentials are stored unencrypted."
    })
    IDENTITIES_FILE.write_text(json.dumps(records, indent=2), encoding="utf-8")
    _emit(on_step, "account_save", "done", f"Saved to {IDENTITIES_FILE.name}")
    return account


# ---------------------------------------------------------------------------
# GUI (CustomTkinter)
# ---------------------------------------------------------------------------

# Palette constants. Colour pairs are (light, dark) for CustomTkinter.
BG = ("#EEF2F7", "#070B1A")
SIDEBAR = ("#E6EBF2", "#0A0F24")
CARD = ("#FFFFFF", "#101736")
CARD2 = ("#F6F8FB", "#1A2247")
TEXT = ("#0F172A", "#F1F5F9")
MUTED = ("#64748B", "#94A3B8")
ACCENT = "#7C5CFF"
ACCENT_HOVER = "#6A45F5"
SUCCESS = "#22C55E"
WARN = "#F59E0B"
ERROR = "#EF4444"
BORDER = ("#D5DCE8", "#2A3468")
NEUTRAL_BTN = ("#E2E8F0", "#232C59")
NEUTRAL_HOVER = ("#CBD5E1", "#303B73")

SMTP_CONN_CHOICES = (("STARTTLS (587)", "587"), ("Implicit TLS (465)", "465"))
IMAP_CONN_CHOICES = (("SSL/TLS implicit (993)", "993"), ("STARTTLS (143)", "143"))


def smtp_port_for_choice(picked):
    """Map an SMTP connection dropdown label to its numeric port."""
    return "465" if "465" in str(picked) else "587"


def imap_port_for_choice(picked):
    """Map an IMAP connection dropdown label to its numeric port."""
    return "143" if "STARTTLS" in str(picked) else "993"

SERVER_STEP = ("pre", "server", "Notification server")
SEND_STEPS = [
    SERVER_STEP,
    ("send", "smtp_connect", "Connect to SMTP (TCP)"),
    ("send", "smtp_tls", "Secure connection (STARTTLS / TLS)"),
    ("send", "smtp_login", "Authenticate — SMTP LOGIN"),
    ("send", "mime_build", "Build MIME message"),
    ("send", "smtp_transmit", "Transmit MAIL FROM / RCPT TO / DATA"),
    ("send", "notify", "TCP notification + ACK"),
]
FETCH_STEPS = [
    SERVER_STEP,
    ("fetch", "imap_connect", "Connect to IMAP over TLS"),
    ("fetch", "imap_login", "Authenticate — IMAP LOGIN"),
    ("fetch", "imap_select", "SELECT INBOX"),
    ("fetch", "imap_search", "SEARCH ALL"),
    ("fetch", "imap_fetch", "FETCH latest (RFC822)"),
    ("fetch", "imap_decode", "Decode headers & body"),
    ("fetch", "notify", "TCP notification + ACK"),
]
PIPELINE_STEPS = SEND_STEPS + FETCH_STEPS[1:]
ACCOUNT_STEPS = [
    ("account", "account_api", "Create account via Ethereal API"),
    ("account", "account_save", "Save credentials locally"),
]
PING_STEPS = [
    SERVER_STEP,
    ("ping", "notify", "Send test notification + ACK"),
]

STEP_ICONS = {
    "pending": ("○", MUTED),
    "running": ("◉", ACCENT),
    "done": ("✓", SUCCESS),
    "failed": ("✕", ERROR),
    "warn": ("!", WARN),
    "skipped": ("—", MUTED),
}


def _fmt_bytes(value):
    try:
        n = int(value)
    except (TypeError, ValueError):
        return "—"
    if n < 1024:
        return f"{n} B"
    return f"{n / 1024:.1f} KB"


class EmailClientApp(ctk.CTk):
    def __init__(self):
        self.settings = load_settings()
        ctk.set_appearance_mode(self.settings["theme"])
        ctk.set_default_color_theme("blue")
        super().__init__()
        self.title("MailDesk — SMTP / IMAP Email Client")
        screen_w = self.winfo_screenwidth()
        screen_h = self.winfo_screenheight()
        win_w = min(1380, max(1180, screen_w - 40))
        win_h = min(860, max(660, screen_h - 80))
        self.geometry(f"{win_w}x{win_h}+{max(0, (screen_w - win_w) // 2)}+{max(0, (screen_h - win_h) // 2)}")
        self.minsize(1180, 660)

        self.events = queue.Queue()
        self.server_process = None
        self.last_seen_id = None
        self.auto_check = tk.BooleanVar(value=False)
        self.auto_check_stop = threading.Event()
        self._closing = False
        self._auto_generation = 0
        self._poll_seconds = self.settings["poll_seconds"]
        self._op_lock = threading.Lock()
        self._busy = False

        self._build_ui()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(120, self._process_events)
        self.after(600, self._initial_notify_probe)

    # -- layout ---------------------------------------------------------
    def _build_ui(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self.configure(fg_color=BG)

        self._build_sidebar()
        self._build_main()

    def _build_sidebar(self):
        side = ctk.CTkFrame(self, width=232, corner_radius=0, fg_color=SIDEBAR)
        side.grid(row=0, column=0, sticky="nsew")
        side.grid_propagate(False)
        side.columnconfigure(0, weight=1)

        logo_row = ctk.CTkFrame(side, fg_color="transparent")
        logo_row.grid(row=0, column=0, sticky="ew", padx=16, pady=(18, 0))
        logo_box = ctk.CTkFrame(logo_row, fg_color=ACCENT, corner_radius=10, width=40, height=40)
        logo_box.pack(side="left")
        logo_box.pack_propagate(False)
        ctk.CTkLabel(logo_box, text="✉", font=("Segoe UI", 19, "bold"),
                     text_color="white").pack(expand=True)
        ctk.CTkLabel(logo_row, text="MailDesk", font=("Segoe UI", 22, "bold"),
                     text_color=TEXT, anchor="w").pack(side="left", padx=(10, 0))
        ctk.CTkLabel(side, text="Connect  ·  Compose  ·  Communicate", font=("Segoe UI", 10),
                     text_color=MUTED, anchor="w").grid(row=1, column=0, sticky="ew", padx=18, pady=(2, 14))

        self.nav_buttons = {}
        for idx, (page, label) in enumerate([
                ("compose", "✎  Compose"), ("inbox", "▤  Inbox"),
                ("activity", "≣  Activity & Logs"), ("settings", "⚙  Settings")]):
            btn = ctk.CTkButton(side, text=label, font=("Segoe UI", 13, "bold"),
                                corner_radius=10, height=40, anchor="w",
                                fg_color="transparent", hover_color=NEUTRAL_HOVER,
                                text_color=TEXT,
                                command=lambda p=page: self._show_page(p))
            btn.grid(row=2 + idx, column=0, sticky="ew", padx=12, pady=3)
            self.nav_buttons[page] = btn

        # Real INBOX message count from the last IMAP SEARCH (hidden until known).
        self.inbox_badge_var = tk.StringVar(value="")
        self.inbox_badge = ctk.CTkLabel(side, textvariable=self.inbox_badge_var,
                                        font=("Segoe UI", 9, "bold"), text_color="white",
                                        fg_color=ACCENT, corner_radius=9, width=26, height=18)
        self.inbox_badge.grid(row=3, column=0, sticky="e", padx=20)
        self.inbox_badge.grid_remove()

        side.grid_rowconfigure(6, weight=1)

        conn_card = ctk.CTkFrame(side, fg_color=CARD, corner_radius=14,
                                 border_width=1, border_color=BORDER)
        conn_card.grid(row=7, column=0, sticky="ew", padx=12, pady=(6, 10))
        conn_card.columnconfigure(0, weight=1)
        ctk.CTkLabel(conn_card, text="CONNECTIONS", font=("Segoe UI", 10, "bold"),
                     text_color=MUTED, anchor="w").grid(row=0, column=0, sticky="ew", padx=14, pady=(10, 4))
        self.smtp_status_var = tk.StringVar(value="Not tested")
        self.imap_status_var = tk.StringVar(value="Not tested")
        self.notify_status_var = tk.StringVar(value="Checking…")
        self._status_dots = {}
        for row, (key, name, status) in enumerate([
                ("smtp", "SMTP", self.smtp_status_var),
                ("imap", "IMAP", self.imap_status_var),
                ("notify", "Notify :9999", self.notify_status_var)], start=1):
            ctk.CTkLabel(conn_card, text=name, font=("Segoe UI", 11, "bold"),
                         text_color=TEXT, anchor="w").grid(row=row, column=0, sticky="w", padx=14, pady=2)
            right = ctk.CTkFrame(conn_card, fg_color="transparent")
            right.grid(row=row, column=0, sticky="e", padx=12)
            dot = ctk.CTkLabel(right, text="●", font=("Segoe UI", 11), text_color=MUTED)
            dot.pack(side="left", padx=(0, 5))
            self._status_dots[key] = dot
            ctk.CTkLabel(right, textvariable=status, font=("Segoe UI", 10),
                         text_color=MUTED).pack(side="left")

        self.dark_switch = ctk.CTkSwitch(conn_card, text="Dark mode", font=("Segoe UI", 12),
                                         progress_color=ACCENT,
                                         command=self._on_dark_switch)
        self.dark_switch.grid(row=4, column=0, sticky="w", padx=14, pady=(12, 12))
        if ctk.get_appearance_mode() == "Dark":
            self.dark_switch.select()

        uni_card = ctk.CTkFrame(side, fg_color=CARD, corner_radius=14,
                                border_width=1, border_color=BORDER)
        uni_card.grid(row=8, column=0, sticky="ew", padx=12, pady=(0, 16))
        ctk.CTkLabel(uni_card, text="Alexandria University", font=("Segoe UI", 12, "bold"),
                     text_color=TEXT, anchor="w").grid(row=0, column=0, sticky="ew", padx=14, pady=(10, 0))
        ctk.CTkLabel(uni_card, text="Faculty of Computing and Data Science\nComputer Networks — Fall 2025",
                     font=("Segoe UI", 10), text_color=MUTED, anchor="w",
                     justify="left").grid(row=1, column=0, sticky="ew", padx=14, pady=(1, 10))

    def _on_dark_switch(self):
        self._set_theme("Dark" if self.dark_switch.get() else "Light")

    def _set_theme(self, mode):
        mode = str(mode).title()
        ctk.set_appearance_mode(mode)
        actual_dark = ctk.get_appearance_mode() == "Dark"
        if actual_dark:
            self.dark_switch.select()
        else:
            self.dark_switch.deselect()
        if hasattr(self, "theme_var"):
            self.theme_var.set(mode)
        self.settings["theme"] = mode
        try:
            save_settings(self._collect_settings())
        except OSError:
            pass

    def _build_main(self):
        main = ctk.CTkFrame(self, fg_color="transparent")
        main.grid(row=0, column=1, sticky="nsew", padx=(0, 0))
        main.grid_columnconfigure(0, weight=1)
        main.grid_columnconfigure(1, weight=0, minsize=352)
        main.grid_rowconfigure(1, weight=1)

        # Top bar: page title / status pill / indeterminate progress.
        top = ctk.CTkFrame(main, fg_color="transparent")
        top.grid(row=0, column=0, columnspan=2, sticky="ew", padx=20, pady=(14, 6))
        top.grid_columnconfigure(0, weight=1)
        self.page_title = tk.StringVar(value="Compose email")
        self.page_subtitle = tk.StringVar(value="Send via SMTP, then verify via IMAP — every step is shown live.")
        ctk.CTkLabel(top, textvariable=self.page_title, font=("Segoe UI", 21, "bold"),
                     text_color=TEXT, anchor="w").grid(row=0, column=0, sticky="ew")
        ctk.CTkLabel(top, textvariable=self.page_subtitle, font=("Segoe UI", 11),
                     text_color=MUTED, anchor="w").grid(row=1, column=0, sticky="ew", pady=(1, 0))
        pill = ctk.CTkFrame(top, fg_color=CARD2, corner_radius=14, border_width=1, border_color=BORDER)
        pill.grid(row=0, column=1, rowspan=2, sticky="e")
        self.status_dot_var = tk.StringVar(value="●")
        self.status_var = tk.StringVar(value="Ready")
        self.status_dot_label = ctk.CTkLabel(pill, textvariable=self.status_dot_var,
                                             font=("Segoe UI", 12), text_color=SUCCESS)
        self.status_dot_label.pack(side="left", padx=(12, 4), pady=7)
        ctk.CTkLabel(pill, textvariable=self.status_var, font=("Segoe UI", 11, "bold"),
                     text_color=TEXT).pack(side="left", padx=(0, 14), pady=7)

        self.top_progress = ctk.CTkProgressBar(top, height=6, progress_color=ACCENT,
                                               fg_color=CARD2, mode="indeterminate")
        self.top_progress.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(6, 0))
        self.top_progress.grid_remove()  # only shown while an operation runs

        # Pages (left) + execution panel (right, always visible).
        self.pages_frame = ctk.CTkFrame(main, fg_color="transparent")
        self.pages_frame.grid(row=1, column=0, sticky="nsew", padx=(20, 10), pady=(6, 16))
        self.pages_frame.grid_columnconfigure(0, weight=1)
        self.pages_frame.grid_rowconfigure(0, weight=1)

        self.page_frames = {}
        self._build_compose_page()
        self._build_inbox_page()
        self._build_activity_page()
        self._build_settings_page()
        for frame in self.page_frames.values():
            frame.grid(row=0, column=0, sticky="nsew")

        self._build_execution_panel(main)
        self._show_page("compose")

    def _card(self, parent, title, row, pady=(0, 12)):
        card = ctk.CTkFrame(parent, fg_color=CARD, corner_radius=14,
                            border_width=1, border_color=BORDER)
        card.grid(row=row, column=0, sticky="ew", pady=pady, padx=2)
        card.columnconfigure(0, weight=1)
        ctk.CTkLabel(card, text=title, font=("Segoe UI", 14, "bold"),
                     text_color=TEXT, anchor="w").grid(row=0, column=0, sticky="ew", padx=16, pady=(12, 4))
        inner = ctk.CTkFrame(card, fg_color="transparent")
        inner.grid(row=1, column=0, sticky="new", padx=16, pady=(2, 14))
        inner.columnconfigure(0, weight=1)
        inner.columnconfigure(1, weight=1)
        return inner

    def _field(self, parent, label, var, row, col, masked=False, span=1):
        cell = ctk.CTkFrame(parent, fg_color="transparent")
        cell.grid(row=row, column=col, columnspan=span, sticky="ew",
                  padx=(0 if col == 0 else 6, 0 if (col == 1 or span == 2) else 6), pady=4)
        cell.columnconfigure(0, weight=1)
        ctk.CTkLabel(cell, text=label.upper(), font=("Segoe UI", 10, "bold"),
                     text_color=MUTED, anchor="w").grid(row=0, column=0, sticky="ew", pady=(0, 3))
        entry = ctk.CTkEntry(cell, textvariable=var, height=36, corner_radius=8,
                             fg_color=CARD2, border_color=BORDER, text_color=TEXT,
                             font=("Segoe UI", 12), show="•" if masked else "")
        entry.grid(row=1, column=0, sticky="ew")
        if masked:
            toggle = ctk.CTkButton(cell, text="Show", width=56, height=36, corner_radius=8,
                                   font=("Segoe UI", 10, "bold"), fg_color=NEUTRAL_BTN,
                                   hover_color=NEUTRAL_HOVER, text_color=TEXT,
                                   command=lambda e=entry, b=None: None)
            toggle.grid(row=1, column=1, sticky="e", padx=(6, 0))

            def _toggle(entry=entry, toggle=toggle):
                showing = entry.cget("show") == "•"
                entry.configure(show="" if showing else "•")
                toggle.configure(text="Hide" if showing else "Show",
                                 fg_color=ACCENT if showing else NEUTRAL_BTN,
                                 hover_color=ACCENT_HOVER if showing else NEUTRAL_HOVER,
                                 text_color="white" if showing else TEXT)
            toggle.configure(command=_toggle)
        return entry

    def _choice_field(self, parent, label, var, row, col, values, command):
        """A labelled read-only dropdown (connection/port choices)."""
        cell = ctk.CTkFrame(parent, fg_color="transparent")
        cell.grid(row=row, column=col, sticky="ew",
                  padx=(0 if col == 0 else 6, 0 if col == 1 else 6), pady=4)
        cell.columnconfigure(0, weight=1)
        ctk.CTkLabel(cell, text=label.upper(), font=("Segoe UI", 10, "bold"),
                     text_color=MUTED, anchor="w").grid(row=0, column=0, sticky="ew", pady=(0, 3))
        combo = ctk.CTkComboBox(cell, variable=var, values=list(values), height=36,
                                state="readonly", font=("Segoe UI", 12),
                                dropdown_font=("Segoe UI", 12), fg_color=CARD2,
                                border_color=BORDER, text_color=TEXT,
                                button_color=ACCENT, button_hover_color=ACCENT_HOVER,
                                command=command)
        combo.grid(row=1, column=0, sticky="ew")
        return combo

    @staticmethod
    def _conn_label(choices, port):
        for label, value in choices:
            if str(port) == value:
                return label
        return f"Custom ({port})"

    def _sync_connection_vars(self):
        self.smtp_conn_var.set(self._conn_label(SMTP_CONN_CHOICES, self.vars["smtp_port"].get()))
        self.imap_conn_var.set(self._conn_label(IMAP_CONN_CHOICES, self.vars["imap_port"].get()))

    def _on_smtp_conn(self, choice=None):
        picked = self.smtp_conn_var.get()
        self.vars["smtp_port"].set(smtp_port_for_choice(picked))
        self._log(f"SMTP connection set to {picked} (port {self.vars['smtp_port'].get()}).", "step")

    def _on_imap_conn(self, choice=None):
        picked = self.imap_conn_var.get()
        self.vars["imap_port"].set(imap_port_for_choice(picked))
        self._log(f"IMAP connection set to {picked} (port {self.vars['imap_port'].get()}).", "step")

    def _build_compose_page(self):
        page = ctk.CTkFrame(self.pages_frame, fg_color="transparent")
        self.page_frames["compose"] = page
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(0, weight=1)
        # Scrollable content on top; the action bar below stays pinned visible.
        scroll = ctk.CTkScrollableFrame(page, fg_color="transparent")
        scroll.grid(row=0, column=0, sticky="nsew")
        scroll.grid_columnconfigure(0, weight=1)

        s = self.settings
        self.vars = {
            "sender": tk.StringVar(), "password": tk.StringVar(),
            "smtp_host": tk.StringVar(value=s["smtp_host"]),
            "smtp_port": tk.StringVar(value=str(s["smtp_port"])),
            "imap_host": tk.StringVar(value=s["imap_host"]),
            "imap_port": tk.StringVar(value=str(s["imap_port"])),
            "recipient": tk.StringVar(), "subject": tk.StringVar(),
        }
        self.interval_var = tk.StringVar(value=str(s["poll_seconds"]))
        self.theme_var = tk.StringVar(value=s["theme"])
        self.smtp_conn_var = tk.StringVar(
            value=self._conn_label(SMTP_CONN_CHOICES, self.vars["smtp_port"].get()))
        self.imap_conn_var = tk.StringVar(
            value=self._conn_label(IMAP_CONN_CHOICES, self.vars["imap_port"].get()))

        # Animated hero: packets flow client -> TLS -> mail server while a
        # real operation runs; the node for the current step pulses.
        self._hero_focus = None
        self._hero_busy = False
        self._hero_failed = False
        self._hero_op_failed = False
        self._hero_success = False
        self._hero_t = 0.0
        self._hero_after = None
        self._hero_w = 0
        self.hero_canvas = tk.Canvas(scroll, height=100, highlightthickness=0,
                                     bd=0, bg="#0D1132")
        self.hero_canvas.grid(row=0, column=0, sticky="ew", padx=2, pady=(0, 10))
        self.hero_canvas.bind("<Configure>", self._on_hero_resize)
        self.after(150, self._draw_hero)

        account = self._card(scroll, "Account & mail server", 1)
        ctk.CTkLabel(account, text="SAVED ETHEREAL ACCOUNT (LOCAL)", font=("Segoe UI", 10, "bold"),
                     text_color=MUTED, anchor="w").grid(row=0, column=0, sticky="w", pady=(2, 3))
        self.account_count_var = tk.StringVar(value="")
        ctk.CTkLabel(account, textvariable=self.account_count_var, font=("Segoe UI", 10),
                     text_color=ACCENT, anchor="e").grid(row=0, column=1, sticky="e", pady=(2, 3))
        picker_row = ctk.CTkFrame(account, fg_color="transparent")
        picker_row.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(0, 8))
        picker_row.columnconfigure(0, weight=1)
        self.account_pick_var = tk.StringVar(value="Select a saved account…")
        self.account_combo = ctk.CTkComboBox(
            picker_row, variable=self.account_pick_var, height=36,
            font=("Segoe UI", 12), dropdown_font=("Segoe UI", 12),
            fg_color=CARD2, border_color=BORDER, text_color=TEXT,
            button_color=ACCENT, button_hover_color=ACCENT_HOVER,
            command=self._on_pick_account)
        self.account_combo.grid(row=0, column=0, sticky="ew", padx=(0, 8))
        ctk.CTkButton(picker_row, text="Refresh", width=86, height=36, corner_radius=9,
                      font=("Segoe UI", 11, "bold"), fg_color=NEUTRAL_BTN,
                      hover_color=NEUTRAL_HOVER, text_color=TEXT,
                      command=lambda: self._refresh_account_list(log_result=True)).grid(
                          row=0, column=1, sticky="e")
        self._field(account, "Sender email", self.vars["sender"], 2, 0)
        self._field(account, "Password", self.vars["password"], 2, 1, masked=True)
        self._field(account, "SMTP host", self.vars["smtp_host"], 3, 0)
        self._choice_field(account, "SMTP connection · port", self.smtp_conn_var, 3, 1,
                           [label for label, _ in SMTP_CONN_CHOICES], self._on_smtp_conn)
        self._field(account, "IMAP host", self.vars["imap_host"], 4, 0)
        self._choice_field(account, "IMAP connection · port", self.imap_conn_var, 4, 1,
                           [label for label, _ in IMAP_CONN_CHOICES], self._on_imap_conn)
        ctk.CTkLabel(account,
                     text="Ethereal IMAP works on SSL 993 (both SMTP 587 STARTTLS and 465 work). "
                          "IMAP 143/STARTTLS is for real servers that offer it.",
                     font=("Segoe UI", 9), text_color=MUTED, anchor="w",
                     justify="left").grid(row=5, column=0, columnspan=2, sticky="ew", pady=(2, 0))
        self._refresh_account_list()

        compose = self._card(scroll, "Compose email", 2)
        self._field(compose, "Recipient email", self.vars["recipient"], 0, 0, span=2)
        self._field(compose, "Subject", self.vars["subject"], 1, 0, span=2)
        ctk.CTkLabel(compose, text="MESSAGE", font=("Segoe UI", 10, "bold"),
                     text_color=MUTED, anchor="w").grid(row=2, column=0, columnspan=2, sticky="ew", pady=(8, 3))
        self.body = ctk.CTkTextbox(compose, height=92, corner_radius=10, wrap="word",
                                   fg_color=CARD2, border_width=1, border_color=BORDER,
                                   text_color=TEXT, font=("Segoe UI", 12))
        self.body.grid(row=3, column=0, columnspan=2, sticky="ew")
        self.body.bind("<Control-Return>", self._shortcut_send)
        self.body.bind("<KeyRelease>", lambda _e: self._update_char_count())
        self.char_count_var = tk.StringVar(value="0 characters")
        ctk.CTkLabel(compose, textvariable=self.char_count_var, font=("Segoe UI", 10),
                     text_color=MUTED, anchor="w").grid(row=4, column=0, sticky="w", pady=(4, 0))
        hint_row = ctk.CTkFrame(compose, fg_color="transparent")
        hint_row.grid(row=4, column=1, sticky="e", pady=(4, 0))
        ctk.CTkLabel(hint_row, text="Enter = new line  ·  Ctrl + Enter = send", font=("Segoe UI", 10),
                     text_color=MUTED, anchor="e").pack(side="left", padx=(0, 10))
        ctk.CTkButton(hint_row, text="↺  Clear", width=84, height=30, corner_radius=8,
                      font=("Segoe UI", 10, "bold"), fg_color="transparent",
                      hover_color=NEUTRAL_HOVER, text_color=TEXT,
                      border_width=1, border_color=BORDER,
                      command=self._clear_compose).pack(side="left")

        actions = ctk.CTkFrame(page, fg_color="transparent")
        actions.grid(row=1, column=0, sticky="ew", pady=(10, 2), padx=2)
        for i in range(3):
            actions.columnconfigure(i, weight=1)
        self.btn_send = ctk.CTkButton(actions, text="➤  Send email", height=44, corner_radius=11,
                                      font=("Segoe UI", 13, "bold"), fg_color=ACCENT,
                                      hover_color=ACCENT_HOVER, text_color="white",
                                      command=self.on_send)
        self.btn_send.grid(row=0, column=0, sticky="ew", padx=(0, 6))
        self.btn_fetch = ctk.CTkButton(actions, text="Fetch latest", height=44, corner_radius=11,
                                       font=("Segoe UI", 13, "bold"), fg_color=NEUTRAL_BTN,
                                       hover_color=NEUTRAL_HOVER, text_color=TEXT,
                                       command=self.on_fetch)
        self.btn_fetch.grid(row=0, column=1, sticky="ew", padx=6)
        self.btn_verify = ctk.CTkButton(actions, text="Send & verify", height=44, corner_radius=11,
                                        font=("Segoe UI", 13, "bold"), fg_color="transparent",
                                        hover_color=NEUTRAL_HOVER, text_color=TEXT,
                                        border_width=2, border_color=ACCENT,
                                        command=self.on_send_verify)
        self.btn_verify.grid(row=0, column=2, sticky="ew", padx=(6, 0))
        self.action_buttons = [self.btn_send, self.btn_fetch, self.btn_verify]

        quick = self._card(scroll, "Quick actions", 3, pady=(0, 0))
        self.btn_generate = ctk.CTkButton(quick, text="Generate 2 Ethereal test accounts",
                                          height=38, corner_radius=10, font=("Segoe UI", 12, "bold"),
                                          fg_color=NEUTRAL_BTN, hover_color=NEUTRAL_HOVER,
                                          text_color=TEXT, command=self.on_generate_accounts)
        self.btn_generate.grid(row=0, column=0, sticky="ew", padx=(0, 6))
        self.btn_ping = ctk.CTkButton(quick, text="Ping notification server",
                                      height=38, corner_radius=10, font=("Segoe UI", 12, "bold"),
                                      fg_color=NEUTRAL_BTN, hover_color=NEUTRAL_HOVER,
                                      text_color=TEXT, command=self.on_ping)
        self.btn_ping.grid(row=0, column=1, sticky="ew", padx=(6, 0))
        self.action_buttons += [self.btn_generate, self.btn_ping]
        ctk.CTkLabel(quick,
                     text="Ethereal captures outgoing mail in the sender mailbox — it does not deliver "
                          "to the real recipient. Send to any address, then Fetch latest / Send & verify.",
                     font=("Segoe UI", 10), text_color=MUTED, anchor="w", wraplength=640,
                     justify="left").grid(row=1, column=0, columnspan=2, sticky="ew", pady=(8, 0))

    def _build_inbox_page(self):
        page = ctk.CTkScrollableFrame(self.pages_frame, fg_color="transparent")
        self.page_frames["inbox"] = page
        page.grid_columnconfigure(0, weight=1)

        viewer = self._card(page, "Latest email", 0)
        viewer.columnconfigure(1, weight=1)
        self.email_vars = {k: tk.StringVar(value="—") for k in ("subject", "from", "date", "id")}
        for row, (key, label) in enumerate([("subject", "Subject"), ("from", "From"),
                                            ("date", "Date"), ("id", "Message ID")]):
            ctk.CTkLabel(viewer, text=label.upper(), font=("Segoe UI", 10, "bold"),
                         text_color=MUTED, anchor="w").grid(row=row, column=0, sticky="nw", padx=(0, 12), pady=4)
            ctk.CTkLabel(viewer, textvariable=self.email_vars[key], font=("Segoe UI", 12),
                         text_color=TEXT, anchor="w", wraplength=560,
                         justify="left").grid(row=row, column=1, sticky="ew", pady=4)
        ctk.CTkLabel(viewer, text="BODY", font=("Segoe UI", 10, "bold"),
                     text_color=MUTED, anchor="w").grid(row=4, column=0, columnspan=2, sticky="ew", pady=(10, 3))
        self.email_body = ctk.CTkTextbox(viewer, height=180, corner_radius=10, wrap="word",
                                         fg_color=CARD2, border_width=1, border_color=BORDER,
                                         text_color=TEXT, font=("Segoe UI", 12))
        self.email_body.grid(row=5, column=0, columnspan=2, sticky="ew")
        self.email_body.insert("0.0", "Nothing fetched yet. Use “Fetch latest” or “Send & verify”.")
        self.email_body.configure(state="disabled")

        auto = self._card(page, "Auto-check inbox", 1, pady=(0, 0))
        self.auto_switch = ctk.CTkSwitch(auto, text="Auto-check every", variable=self.auto_check,
                                         progress_color=ACCENT, font=("Segoe UI", 12, "bold"),
                                         command=self._toggle_auto_check)
        self.auto_switch.grid(row=0, column=0, sticky="w")
        self.interval_box = ctk.CTkComboBox(auto, variable=self.interval_var, width=110, height=34,
                                            values=[str(v) for v in POLL_CHOICES],
                                            font=("Segoe UI", 12), dropdown_font=("Segoe UI", 12),
                                            command=self._on_interval_changed)
        self.interval_box.grid(row=0, column=1, sticky="w", padx=(8, 0))
        ctk.CTkLabel(auto, text="seconds", font=("Segoe UI", 12), text_color=MUTED).grid(row=0, column=2, sticky="w")
        self.countdown_var = tk.StringVar(value="Auto-check is off")
        ctk.CTkLabel(auto, textvariable=self.countdown_var, font=("Segoe UI", 11, "bold"),
                     text_color=ACCENT, anchor="w").grid(row=1, column=0, columnspan=3, sticky="ew", pady=(8, 0))
        ctk.CTkLabel(auto,
                     text="First check records a baseline, so an old message never triggers a push "
                          "notification. Plyer toasts appear only when the newest Message ID changes. "
                          "Changing the interval while this is on applies from the next cycle.",
                     font=("Segoe UI", 10), text_color=MUTED, anchor="w", wraplength=640,
                     justify="left").grid(row=2, column=0, columnspan=3, sticky="ew", pady=(4, 0))

    def _build_activity_page(self):
        page = ctk.CTkFrame(self.pages_frame, fg_color="transparent")
        self.page_frames["activity"] = page
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(1, weight=1)

        header = ctk.CTkFrame(page, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        header.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(header, text="Activity log", font=("Segoe UI", 15, "bold"),
                     text_color=TEXT, anchor="w").grid(row=0, column=0, sticky="w")
        for idx, (text, cmd) in enumerate([("Clear", self._clear_log),
                                           ("Copy", self._copy_log),
                                           ("Save log…", self._save_log)]):
            ctk.CTkButton(header, text=text, width=92, height=34, corner_radius=9,
                          font=("Segoe UI", 11, "bold"), fg_color=NEUTRAL_BTN,
                          hover_color=NEUTRAL_HOVER, text_color=TEXT,
                          command=cmd).grid(row=0, column=1 + idx, sticky="e", padx=(6, 0))

        self.log = ctk.CTkTextbox(page, corner_radius=12, wrap="word",
                                  fg_color=CARD, border_width=1, border_color=BORDER,
                                  text_color=TEXT, font=("Consolas", 11))
        self.log.grid(row=1, column=0, sticky="nsew")
        for tag, colour in [("success", SUCCESS), ("error", ERROR),
                            ("warn", WARN), ("step", ACCENT)]:
            try:
                self.log.tag_config(tag, foreground=colour)
            except Exception:
                pass
        ctk.CTkLabel(page,
                     text="Packet/byte figures are application-layer estimates from NetworkMetrics, "
                          "not Wireshark counts. See docs/ for the captures and Technical Report.",
                     font=("Segoe UI", 10), text_color=MUTED, anchor="w",
                     justify="left").grid(row=2, column=0, sticky="ew", pady=(6, 0))

    def _build_settings_page(self):
        page = ctk.CTkScrollableFrame(self.pages_frame, fg_color="transparent")
        self.page_frames["settings"] = page
        page.grid_columnconfigure(0, weight=1)

        appear = self._card(page, "Appearance & behaviour", 0)
        ctk.CTkLabel(appear, text="Theme", font=("Segoe UI", 12, "bold"),
                     text_color=TEXT, anchor="w").grid(row=0, column=0, sticky="w")
        seg = ctk.CTkSegmentedButton(appear, values=["Light", "Dark", "System"],
                                     variable=self.theme_var, font=("Segoe UI", 12, "bold"),
                                     fg_color=CARD2, selected_color=ACCENT,
                                     selected_hover_color=ACCENT_HOVER,
                                     command=self._set_theme)
        seg.grid(row=0, column=1, sticky="e")
        ctk.CTkLabel(appear, text="Auto-check interval (seconds)", font=("Segoe UI", 12, "bold"),
                     text_color=TEXT, anchor="w").grid(row=1, column=0, sticky="w", pady=(12, 0))
        ctk.CTkComboBox(appear, variable=self.interval_var, width=110, height=34,
                        values=[str(v) for v in POLL_CHOICES], font=("Segoe UI", 12),
                        dropdown_font=("Segoe UI", 12),
                        command=self._on_interval_changed).grid(row=1, column=1, sticky="e", pady=(12, 0))

        notify = self._card(page, "Local notification server", 1)
        ctk.CTkLabel(notify, text=f"Address:  {NOTIFY_HOST}:{NOTIFY_PORT}  (plain TCP, loopback only)\n"
                                  f"Status:    ", font=("Segoe UI", 11), text_color=TEXT,
                     anchor="w", justify="left").grid(row=0, column=0, columnspan=2, sticky="ew")
        ctk.CTkLabel(notify, textvariable=self.notify_status_var, font=("Segoe UI", 11, "bold"),
                     text_color=ACCENT, anchor="w").grid(row=0, column=1, sticky="e")
        ctk.CTkButton(notify, text="Check status (local probe)", height=36, corner_radius=9,
                      font=("Segoe UI", 11, "bold"), fg_color=NEUTRAL_BTN,
                      hover_color=NEUTRAL_HOVER, text_color=TEXT,
                      command=self._on_check_notify).grid(row=1, column=0, sticky="ew", padx=(0, 6), pady=(8, 0))
        ctk.CTkButton(notify, text="Ping server", height=36, corner_radius=9,
                      font=("Segoe UI", 11, "bold"), fg_color=NEUTRAL_BTN,
                      hover_color=NEUTRAL_HOVER, text_color=TEXT,
                      command=self.on_ping).grid(row=1, column=1, sticky="ew", padx=(6, 0), pady=(8, 0))

        security = self._card(page, "Security notes", 2)
        ctk.CTkLabel(security,
                     text="• identities.json stores Ethereal passwords unencrypted — disposable test "
                          "accounts only, and the file is excluded from Git.\n"
                     "• MAILMIND_SSLKEYLOG is off by default. It exports TLS session secrets for "
                          "Wireshark decryption of your own captures; never publish that key log.\n"
                     "• Server hosts/ports, theme and poll interval are saved locally in "
                          "settings.json (git-ignored). Credentials are never saved in settings.",
                     font=("Segoe UI", 11), text_color=MUTED, anchor="w", wraplength=640,
                     justify="left").grid(row=0, column=0, columnspan=2, sticky="ew")

        about = self._card(page, "About this project", 3, pady=(0, 0))
        ctk.CTkLabel(about,
                     text="University Computer Networks project: a Python SMTP/IMAP client tested "
                          "against Ethereal, a local TCP notification server, and Wireshark "
                          "performance analysis. Sending supports STARTTLS (587) and implicit TLS "
                          "(465); fetching always reads the newest INBOX message. Attachments and "
                          "HTML bodies are out of scope and are not claimed by this app.",
                     font=("Segoe UI", 11), text_color=MUTED, anchor="w", wraplength=640,
                     justify="left").grid(row=0, column=0, columnspan=2, sticky="ew")

        buttons = ctk.CTkFrame(page, fg_color="transparent")
        buttons.grid(row=4, column=0, sticky="ew", pady=(12, 0), padx=2)
        buttons.columnconfigure(0, weight=1)
        buttons.columnconfigure(1, weight=1)
        ctk.CTkButton(buttons, text="Save settings", height=40, corner_radius=10,
                      font=("Segoe UI", 12, "bold"), fg_color=ACCENT, hover_color=ACCENT_HOVER,
                      text_color="white", command=self._on_save_settings).grid(row=0, column=0, sticky="ew", padx=(0, 6))
        ctk.CTkButton(buttons, text="Reset server defaults", height=40, corner_radius=10,
                      font=("Segoe UI", 12, "bold"), fg_color=NEUTRAL_BTN, hover_color=NEUTRAL_HOVER,
                      text_color=TEXT, command=self._on_reset_defaults).grid(row=0, column=1, sticky="ew", padx=(6, 0))

    # -- animated hero banner (client -> TLS -> mail server) -------------
    def _on_hero_resize(self, event):
        if event.width and event.width != self._hero_w:
            self._hero_w = event.width
            self._draw_hero()

    def _hero_set_running(self, running):
        if not hasattr(self, "hero_canvas"):
            return
        self._hero_busy = bool(running)
        if running:
            self._hero_failed = False
            self._hero_op_failed = False
            self._hero_success = False
            if self._hero_after is None:
                self._hero_tick()
        else:
            self._hero_success = (not self._hero_op_failed
                                  and self._hero_focus is not None)
            self._draw_hero()

    def _hero_tick(self):
        self._hero_after = None
        if self._closing or not hasattr(self, "hero_canvas"):
            return
        if not self._hero_busy:
            self._draw_hero()
            return
        self._hero_t += 0.045
        self._draw_hero()
        self._hero_after = self.after(45, self._hero_tick)

    def _draw_hero(self):
        canvas = getattr(self, "hero_canvas", None)
        if canvas is None:
            return
        try:
            if not canvas.winfo_exists():
                return
        except Exception:
            return
        width = canvas.winfo_width()
        if width < 80:
            width = 820
        height = 100
        cy = 36
        radius = 23
        import math
        import random

        canvas.delete("all")
        # Purple wave ribbons along the bottom.
        for k, colour in enumerate(("#3B2A72", "#55349B", "#2A1E5C")):
            pts = []
            for x in range(0, width + 12, 12):
                pts.extend((x, 84 + k * 6 + 4 * math.sin(x / 170.0 + k * 1.3)))
            canvas.create_line(pts, fill=colour, width=2)
        # Deterministic abstract network dots/links.
        rng = random.Random(42)
        points = [(rng.random() * width, rng.random() * 58) for _ in range(30)]
        for i, (x1, y1) in enumerate(points):
            for x2, y2 in points[i + 1:]:
                if math.hypot(x2 - x1, y2 - y1) < 150:
                    canvas.create_line(x1, y1, x2, y2, fill="#2E3468", width=1)
        for x, y in points:
            canvas.create_oval(x - 1.5, y - 1.5, x + 1.5, y + 1.5, fill="#7C84C8", outline="")

        centers = [width * 0.17, width * 0.50, width * 0.83]
        kinds = [("client", "Email Client"), ("tls", "TLS Encryption"),
                 ("server", "Mail Server")]
        # Dotted links between nodes.
        for a, b in ((centers[0], centers[1]), (centers[1], centers[2])):
            x = a + radius + 6
            while x < b - radius - 6:
                canvas.create_oval(x - 2, cy - 2, x + 2, cy + 2,
                                   fill="#7A68F5", outline="")
                x += 14
        # Moving packets along both links, only while an operation runs.
        if self._hero_busy:
            for a, b in ((centers[0], centers[1]), (centers[1], centers[2])):
                for offset in (0.0, 0.38, 0.71):
                    phase = (self._hero_t * 0.42 + offset) % 1.0
                    x = a + (b - a) * phase
                    canvas.create_oval(x - 6, cy - 6, x + 6, cy + 6,
                                       fill="#7C5CFF", outline="")
                    canvas.create_oval(x - 2.5, cy - 2.5, x + 2.5, cy + 2.5,
                                       fill="#FFFFFF", outline="")
        # Nodes, icons and labels.
        t = self._hero_t
        for centre_x, (kind, label) in zip(centers, kinds):
            is_focus = self._hero_focus == kind
            if self._hero_busy and is_focus:
                ring = radius + 5 + 2 * math.sin(t * 7)
                canvas.create_oval(centre_x - ring, cy - ring, centre_x + ring, cy + ring,
                                   outline="#A78BFA", width=2)
            if is_focus and self._hero_failed:
                outline_colour, outline_w = ERROR, 3
            elif is_focus and self._hero_success and not self._hero_busy:
                outline_colour, outline_w = SUCCESS, 3
            elif is_focus and self._hero_busy:
                outline_colour, outline_w = "#A78BFA", 3
            else:
                outline_colour, outline_w = "#8B7CFF", 2
            canvas.create_oval(centre_x - radius, cy - radius, centre_x + radius, cy + radius,
                               fill="#191442", outline=outline_colour, width=outline_w)
            ink = "#CFC8FF"
            if kind == "client":
                canvas.create_rectangle(centre_x - 11, cy - 8, centre_x + 11, cy + 5,
                                        outline=ink, width=2)
                canvas.create_line(centre_x - 14, cy + 9, centre_x + 14, cy + 9,
                                   fill=ink, width=2)
            elif kind == "tls":
                shield = [centre_x, cy - 12, centre_x + 10, cy - 8, centre_x + 10, cy + 2,
                          centre_x, cy + 12, centre_x - 10, cy + 2, centre_x - 10, cy - 8]
                canvas.create_polygon(shield, outline=ink, width=2, fill="")
                canvas.create_rectangle(centre_x - 4, cy - 1, centre_x + 4, cy + 6,
                                        outline=ink, width=2)
                canvas.create_arc(centre_x - 3, cy - 6, centre_x + 3, cy + 1,
                                  start=180, extent=180, outline=ink, width=2)
            else:
                for i in range(3):
                    y0 = cy - 11 + i * 8
                    canvas.create_rectangle(centre_x - 11, y0, centre_x + 11, y0 + 6,
                                            outline=ink, width=2)
                    canvas.create_oval(centre_x - 8, y0 + 2, centre_x - 6, y0 + 4,
                                       fill=ink, outline="")
            canvas.create_text(centre_x, cy + radius + 15, text=label,
                               fill="#E1E4FF", font=("Segoe UI", 10, "bold"))

    def _build_execution_panel(self, parent):
        panel = ctk.CTkFrame(parent, fg_color=CARD, corner_radius=16, width=352,
                             border_width=1, border_color=BORDER)
        panel.grid(row=1, column=1, sticky="nsew", padx=(10, 20), pady=(6, 16))
        panel.grid_propagate(False)
        panel.grid_columnconfigure(0, weight=1)
        panel.grid_rowconfigure(3, weight=1)

        ctk.CTkLabel(panel, text="≋  Execution pipeline", font=("Segoe UI", 15, "bold"),
                     text_color=TEXT, anchor="w").grid(row=0, column=0, sticky="ew", padx=16, pady=(14, 0))
        self.pipeline_state_var = tk.StringVar(value="Idle")
        state_pill = ctk.CTkFrame(panel, fg_color=CARD2, corner_radius=11,
                                  border_width=1, border_color=BORDER)
        state_pill.grid(row=0, column=0, sticky="e", padx=16, pady=(14, 0))
        self.pipeline_state_label = ctk.CTkLabel(
            state_pill, textvariable=self.pipeline_state_var,
            font=("Segoe UI", 10, "bold"), text_color=MUTED)
        self.pipeline_state_label.pack(padx=10, pady=4)
        self.task_var = tk.StringVar(value="No operation running")
        ctk.CTkLabel(panel, textvariable=self.task_var, font=("Segoe UI", 11, "bold"),
                     text_color=ACCENT, anchor="w", wraplength=300,
                     justify="left").grid(row=1, column=0, sticky="ew", padx=16, pady=(2, 8))

        self.panel_progress = ctk.CTkProgressBar(panel, height=10, progress_color=ACCENT,
                                                 fg_color=CARD2, mode="determinate")
        self.panel_progress.grid(row=2, column=0, sticky="ew", padx=16, pady=(0, 2))
        self.panel_progress.set(0)

        self.steps_frame = ctk.CTkScrollableFrame(panel, fg_color="transparent", height=236)
        self.steps_frame.grid(row=3, column=0, sticky="nsew", padx=10, pady=(4, 4))
        self.steps_frame.grid_columnconfigure(0, weight=1)
        self.steps_placeholder = ctk.CTkLabel(
            self.steps_frame,
            text="Run Send, Fetch or Send & verify and every real "
                 "protocol step will appear here as it happens.",
            font=("Segoe UI", 11), text_color=MUTED, anchor="w", wraplength=290,
            justify="left")
        self.steps_placeholder.grid(row=0, column=0, sticky="ew", padx=8, pady=8)
        self.step_rows = {}

        live_head = ctk.CTkFrame(panel, fg_color="transparent")
        live_head.grid(row=4, column=0, sticky="ew", padx=16, pady=(10, 4))
        live_head.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(live_head, text="▸  Live logs", font=("Segoe UI", 12, "bold"),
                     text_color=TEXT, anchor="w").grid(row=0, column=0, sticky="w")
        ctk.CTkButton(live_head, text="Clear logs", width=84, height=28, corner_radius=8,
                      font=("Segoe UI", 10, "bold"), fg_color=NEUTRAL_BTN,
                      hover_color=NEUTRAL_HOVER, text_color=TEXT,
                      command=self._clear_log).grid(row=0, column=1, sticky="e")
        self.mini_log = ctk.CTkTextbox(panel, height=96, corner_radius=10, wrap="word",
                                       fg_color=CARD2, border_width=1, border_color=BORDER,
                                       text_color=TEXT, font=("Consolas", 9))
        self.mini_log.grid(row=5, column=0, sticky="ew", padx=16)
        for tag, colour in [("success", SUCCESS), ("error", ERROR),
                            ("warn", WARN), ("step", ACCENT)]:
            try:
                self.mini_log.tag_config(tag, foreground=colour)
            except Exception:
                pass

        stats = ctk.CTkFrame(panel, fg_color="transparent")
        stats.grid(row=6, column=0, sticky="ew", padx=16, pady=(10, 2))
        stats.columnconfigure(0, weight=1)
        stats.columnconfigure(1, weight=1)
        self.stat_vars = {
            "duration": tk.StringVar(value="—"),
            "payload": tk.StringVar(value="—"),
            "packets": tk.StringVar(value="—"),
            "bytes_est": tk.StringVar(value="—"),
        }
        for idx, (key, label) in enumerate([("duration", "Duration"), ("payload", "Payload"),
                                            ("packets", "App-layer calls*"), ("bytes_est", "App bytes*")]):
            cell = ctk.CTkFrame(stats, fg_color=CARD2, corner_radius=10)
            cell.grid(row=idx // 2, column=idx % 2, sticky="ew", padx=3, pady=3)
            ctk.CTkLabel(cell, text=label.upper(), font=("Segoe UI", 9, "bold"),
                         text_color=MUTED, anchor="w").grid(row=0, column=0, sticky="ew", padx=10, pady=(7, 0))
            ctk.CTkLabel(cell, textvariable=self.stat_vars[key], font=("Segoe UI", 13, "bold"),
                         text_color=TEXT, anchor="w").grid(row=1, column=0, sticky="ew", padx=10, pady=(0, 7))
        ctk.CTkLabel(panel, text="*Application-layer estimates, not Wireshark counts.",
                     font=("Segoe UI", 9), text_color=MUTED, anchor="w").grid(
                         row=7, column=0, sticky="ew", padx=16)

        ctk.CTkLabel(panel, text="RESULT", font=("Segoe UI", 10, "bold"),
                     text_color=MUTED, anchor="w").grid(row=8, column=0, sticky="ew", padx=16, pady=(12, 2))
        self.result_var = tk.StringVar(value="—")
        ctk.CTkLabel(panel, textvariable=self.result_var, font=("Segoe UI", 11),
                     text_color=TEXT, anchor="w", wraplength=300,
                     justify="left").grid(row=9, column=0, sticky="ew", padx=16, pady=(0, 14))

    # -- navigation / busy state ---------------------------------------
    _PAGE_INFO = {
        "compose": ("➤  Compose email", "Send via SMTP, then verify via IMAP — every step is shown live."),
        "inbox": ("▤  Inbox viewer", "The newest INBOX message, decoded headers and plain-text body."),
        "activity": ("≣  Activity & logs", "Timestamped operations, step details, errors and metrics."),
        "settings": ("⚙  Settings", "Servers, theme, auto-check interval and security notes."),
    }

    def _show_page(self, page):
        for frame in self.page_frames.values():
            frame.grid_remove()
        self.page_frames[page].grid()
        title, subtitle = self._PAGE_INFO[page]
        self.page_title.set(title)
        self.page_subtitle.set(subtitle)
        for name, btn in self.nav_buttons.items():
            if name == page:
                btn.configure(fg_color=ACCENT, text_color="white", hover_color=ACCENT_HOVER)
            else:
                btn.configure(fg_color="transparent", text_color=TEXT, hover_color=NEUTRAL_HOVER)

    def _set_busy(self, busy, task=""):
        self._busy = busy
        for btn in getattr(self, "action_buttons", []):
            btn.configure(state="disabled" if busy else "normal")
        if busy:
            self.status_var.set(task or "Working…")
            self.status_dot_label.configure(text_color=ACCENT)
            self.task_var.set(task or "Working…")
            if hasattr(self, "pipeline_state_var"):
                self.pipeline_state_var.set("Running…")
                self.pipeline_state_label.configure(text_color=ACCENT)
            self._hero_set_running(True)
            self.top_progress.grid()
            self.top_progress.start()
        else:
            self.status_var.set("Ready")
            self.status_dot_label.configure(text_color=SUCCESS)
            self.task_var.set("No operation running")
            if hasattr(self, "pipeline_state_var"):
                self.pipeline_state_var.set("Idle")
                self.pipeline_state_label.configure(text_color=MUTED)
            self._hero_set_running(False)
            self.top_progress.stop()
            self.top_progress.grid_remove()

    def _reset_pipeline(self, steps, task):
        for widget in self.steps_frame.winfo_children():
            widget.destroy()
        self.step_rows = {}
        for idx, (phase, step_id, label) in enumerate(steps):
            row = ctk.CTkFrame(self.steps_frame, fg_color="transparent")
            row.grid(row=idx, column=0, sticky="ew", padx=6, pady=2)
            row.columnconfigure(1, weight=1)
            icon = ctk.CTkLabel(row, text="○", font=("Segoe UI", 13, "bold"), text_color=MUTED, width=22)
            icon.grid(row=0, column=0, sticky="nw")
            ctk.CTkLabel(row, text=label, font=("Segoe UI", 11, "bold"),
                         text_color=TEXT, anchor="w").grid(row=0, column=1, sticky="ew")
            step_time = ctk.CTkLabel(row, text="", font=("Segoe UI", 9),
                                     text_color=MUTED, anchor="e")
            step_time.grid(row=0, column=2, sticky="e", padx=(4, 2))
            detail = ctk.CTkLabel(row, text="", font=("Segoe UI", 10), text_color=MUTED,
                                  anchor="w", wraplength=248, justify="left")
            detail.grid(row=1, column=1, columnspan=2, sticky="ew")
            self.step_rows[(phase, step_id)] = (icon, detail, step_time)
        self.panel_progress.set(0)
        self.task_var.set(task)
        try:
            self.steps_frame._parent_canvas.yview_moveto(0)
        except Exception:
            pass

    def _apply_step(self, phase, step_id, status, detail):
        row = self.step_rows.get((phase, step_id))
        if row is None:
            return
        icon, detail_label, time_label = row
        if status == "failed":
            self._hero_failed = True
            self._hero_op_failed = True
        elif status in ("running", "done"):
            self._hero_failed = False
            # Focus the hero node that matches this real protocol stage.
            if step_id in ("smtp_tls",) or step_id.endswith("tls"):
                self._hero_focus = "tls"
            elif step_id in ("smtp_connect", "imap_connect", "server", "notify", "account_save"):
                self._hero_focus = "client"
            elif step_id in ("smtp_transmit", "imap_fetch", "imap_search", "account_api"):
                self._hero_focus = "server"
            else:
                self._hero_focus = "tls"
        symbol, colour = STEP_ICONS.get(status, STEP_ICONS["pending"])
        icon.configure(text=symbol, text_color=colour)
        if status != "pending":
            time_label.configure(text=datetime.now().strftime("%H:%M:%S"))
        if detail:
            detail_label.configure(text=detail)
        total = max(1, len(self.step_rows))
        finished = 0
        for ic, _dl, _tm in self.step_rows.values():
            if ic.cget("text") in ("✓", "!", "—", "✕"):
                finished += 1
        self.panel_progress.set(finished / total)
        if status == "running" and detail:
            self.status_var.set(detail[:44])

    # -- dialogs ---------------------------------------------------------
    def _dialog(self, title, message, confirm=False, callback=None):
        win = ctk.CTkToplevel(self)
        win.title(title)
        win.geometry("460x200")
        win.resizable(False, False)
        win.configure(fg_color=CARD)
        win.columnconfigure(0, weight=1)
        ctk.CTkLabel(win, text=title, font=("Segoe UI", 15, "bold"),
                     text_color=TEXT, anchor="w").grid(row=0, column=0, sticky="ew", padx=20, pady=(16, 4))
        ctk.CTkLabel(win, text=message, font=("Segoe UI", 11), text_color=MUTED,
                     anchor="w", wraplength=410, justify="left").grid(row=1, column=0, sticky="ew", padx=20)
        buttons = ctk.CTkFrame(win, fg_color="transparent")
        buttons.grid(row=2, column=0, sticky="e", padx=20, pady=(14, 16))
        if confirm:
            ctk.CTkButton(buttons, text="Cancel", width=100, height=36, corner_radius=9,
                          font=("Segoe UI", 11, "bold"), fg_color=NEUTRAL_BTN,
                          hover_color=NEUTRAL_HOVER, text_color=TEXT,
                          command=win.destroy).pack(side="left", padx=(0, 8))

            def _yes():
                win.destroy()
                if callback:
                    callback()
            ctk.CTkButton(buttons, text="Yes, continue", width=130, height=36, corner_radius=9,
                          font=("Segoe UI", 11, "bold"), fg_color=ACCENT,
                          hover_color=ACCENT_HOVER, text_color="white",
                          command=_yes).pack(side="left")
        else:
            ctk.CTkButton(buttons, text="OK", width=110, height=36, corner_radius=9,
                          font=("Segoe UI", 11, "bold"), fg_color=ACCENT,
                          hover_color=ACCENT_HOVER, text_color="white",
                          command=win.destroy).pack(side="left")
        win.transient(self)
        win.update_idletasks()
        x = self.winfo_rootx() + max(0, (self.winfo_width() - 460) // 2)
        y = self.winfo_rooty() + max(0, (self.winfo_height() - 200) // 2)
        win.geometry(f"+{x}+{y}")
        win.grab_set()
        win.focus_set()

    # -- logging / events ------------------------------------------------
    def _log(self, message, level="info"):
        stamp = datetime.now().strftime("%H:%M:%S")
        self.log.configure(state="normal")
        start = self.log.index("end-1c")
        self.log.insert("end", f"[{stamp}] {message}\n")
        end = self.log.index("end-1c")
        if level in ("success", "error", "warn", "step"):
            try:
                self.log.tag_add(level, start, end)
            except Exception:
                pass
        self.log.see("end")
        self.log.configure(state="disabled")
        mini = getattr(self, "mini_log", None)
        if mini is not None:
            try:
                mini.configure(state="normal")
                m_start = mini.index("end-1c")
                mini.insert("end", f"[{stamp}] [{level.upper()}] {message}\n")
                m_end = mini.index("end-1c")
                if level in ("success", "error", "warn", "step"):
                    mini.tag_add(level, m_start, m_end)
                mini.see("end")
                mini.configure(state="disabled")
            except Exception:
                pass
        if not self._busy:
            self.status_var.set(str(message)[:44])

    def _process_events(self):
        # Drain the queue, then always reschedule. One bad event must never
        # kill the poll loop (that would freeze every worker update).
        if self._closing:
            return
        try:
            while True:
                try:
                    kind, payload = self.events.get_nowait()
                except queue.Empty:
                    break
                try:
                    self._handle_event(kind, payload)
                except Exception:
                    import traceback
                    traceback.print_exc()
        finally:
            if not self._closing:
                self.after(100, self._process_events)

    def _handle_event(self, kind, payload):
        if kind == "log":
            if isinstance(payload, tuple):
                self._log(payload[0], payload[1])
            else:
                self._log(payload)
        elif kind == "step":
            phase, step_id, status, detail = payload
            self._apply_step(phase, step_id, status, detail)
            if status in ("done", "failed") and detail:
                level = "success" if status == "done" else "error"
                self._log(f"{step_id.replace('_', ' ')}: {detail}", level)
        elif kind == "pipeline":
            steps, task = payload
            self._reset_pipeline(steps, task)
        elif kind == "email":
            self._show_email(payload)
        elif kind == "metrics":
            self._show_metrics(payload)
        elif kind == "error":
            self._log(payload, "error")
            self.result_var.set(str(payload))
        elif kind == "busy":
            busy, task = payload
            if busy:
                self._set_busy(True, task)
            elif self._busy:
                self._set_busy(False)
        elif kind == "task":
            self.task_var.set(payload)
        elif kind == "accounts":
            self.vars["sender"].set(payload.get("user", ""))
            self.vars["password"].set(payload.get("pass", ""))
            self._refresh_account_list()
            self._log("Temporary Ethereal account filled into Sender/Password.", "success")
        elif kind == "server_started":
            self.server_process = payload
        elif kind == "notify_status":
            self._set_notify_status(bool(payload))
        elif kind == "countdown":
            self.countdown_var.set(payload)
        elif kind == "smtp_status":
            self._set_smtp_status(payload)
        elif kind == "imap_status":
            self._set_imap_status(payload)

    def _show_metrics(self, m):
        if m.get("message_count") is not None:
            self.inbox_badge_var.set(str(m["message_count"]))
            self.inbox_badge.grid()
        self.stat_vars["duration"].set(f"{m.get('time_s', '—')} s")
        self.stat_vars["packets"].set(str(m.get("packets_est", "—")))
        self.stat_vars["bytes_est"].set(_fmt_bytes(m.get("bytes_est", 0)))
        wire = m.get("wire_size")
        self.stat_vars["payload"].set(_fmt_bytes(wire) if wire else "—")
        self._log(
            f"Time: {m.get('time_s')} s | App-layer calls: {m.get('packets_est')} | "
            f"App bytes (est.): {_fmt_bytes(m.get('bytes_est', 0))}"
            + (f" | Payload: {_fmt_bytes(wire)}" if wire else "")
        )
        if m.get("message"):
            self.result_var.set(m["message"])
            level = "success" if m.get("ok") else "error"
            self._log(m["message"], level)

    def _show_email(self, details):
        if not details:
            return
        self.email_vars["subject"].set(details.get("subject") or "(No subject)")
        self.email_vars["from"].set(details.get("from") or "—")
        self.email_vars["date"].set(details.get("date") or "—")
        if getattr(self, "_last_message_id", None) is not None:
            self.email_vars["id"].set(str(self._last_message_id))
        self.email_body.configure(state="normal")
        self.email_body.delete("0.0", "end")
        self.email_body.insert("0.0", details.get("body") or "(No plain-text body found)")
        self.email_body.configure(state="disabled")
        self._log(f"Latest email displayed: “{details.get('subject') or '(No subject)'}”", "success")

    def _update_char_count(self):
        try:
            count = len(self.body.get("0.0", "end").strip())
        except Exception:
            count = 0
        self.char_count_var.set(f"{count} characters")

    def _clear_compose(self):
        self.vars["recipient"].set("")
        self.vars["subject"].set("")
        self.body.delete("0.0", "end")
        self._update_char_count()
        self._log("Compose fields cleared (account details kept).")

    def _refresh_account_list(self, log_result=False):
        """(Re)load saved Ethereal accounts from local identities.json."""
        records = []
        try:
            data = json.loads(IDENTITIES_FILE.read_text(encoding="utf-8"))
            if isinstance(data, list):
                records = [r for r in data
                           if isinstance(r, dict) and r.get("user") and r.get("pass")]
        except (OSError, ValueError):
            records = []
        self._saved_accounts = records
        users = [r["user"] for r in records]
        if hasattr(self, "account_combo"):
            self.account_combo.configure(values=users or ["No saved accounts yet"])
            self.account_count_var.set(
                f"{len(records)} saved locally" if records else "none saved yet")
        if log_result:
            self._log(f"Saved accounts: {len(records)} found in identities.json "
                      "(local only — excluded from Git).",
                      "success" if records else "warn")
        return records

    def _on_pick_account(self, choice=None):
        picked = self.account_pick_var.get().strip()
        for record in getattr(self, "_saved_accounts", []):
            if record.get("user") == picked:
                self.vars["sender"].set(record["user"])
                self.vars["password"].set(record["pass"])
                if record.get("smtp_host"):
                    self.vars["smtp_host"].set(str(record["smtp_host"]))
                if record.get("smtp_port"):
                    self.vars["smtp_port"].set(str(record["smtp_port"]))
                if record.get("imap_host"):
                    self.vars["imap_host"].set(str(record["imap_host"]))
                if record.get("imap_port"):
                    self.vars["imap_port"].set(str(record["imap_port"]))
                self._sync_connection_vars()
                self._log(f"Loaded saved Ethereal account {record['user']} "
                          "from identities.json.", "success")
                return

    # -- values / validation ---------------------------------------------
    def _values(self):
        return {
            "sender_email": self.vars["sender"].get().strip(),
            "password": self.vars["password"].get(),
            "recipient_email": self.vars["recipient"].get().strip(),
            "subject": self.vars["subject"].get().strip(),
            "body": self.body.get("0.0", "end").rstrip("\n"),
            "smtp_host": self.vars["smtp_host"].get().strip(),
            "smtp_port": self.vars["smtp_port"].get().strip(),
            "imap_host": self.vars["imap_host"].get().strip(),
            "imap_port": self.vars["imap_port"].get().strip(),
        }

    def _validate(self, need_recipient=False, silent=False):
        v = self._values()
        required = ["sender_email", "password", "smtp_host", "smtp_port", "imap_host", "imap_port"]
        if need_recipient:
            required.append("recipient_email")
        missing = [n for n in required if not v[n]]
        problems = []
        if missing:
            problems.append("Please fill: " + ", ".join(missing))
        if v["sender_email"] and not is_plausible_email(v["sender_email"]):
            problems.append("Sender email does not look like an email address.")
        if need_recipient and v["recipient_email"] and not is_plausible_email(v["recipient_email"]):
            problems.append("Recipient email does not look like an email address.")
        for key, label in (("smtp_port", "SMTP port"), ("imap_port", "IMAP port")):
            if v[key]:
                try:
                    _validate_port(v[key], label)
                except ValueError as exc:
                    problems.append(str(exc))
        if problems:
            message = "\n".join(problems)
            self._log(message, "warn")
            if not silent:
                self._dialog("Check the highlighted details", message)
            return None
        return v

    def _collect_settings(self):
        try:
            poll = int(self.interval_var.get())
        except (ValueError, tk.TclError):
            poll = 60
        if poll not in POLL_CHOICES:
            poll = 60
        data = {
            "smtp_host": self.vars["smtp_host"].get().strip() or DEFAULT_SMTP_HOST,
            "smtp_port": DEFAULT_SMTP_PORT,
            "imap_host": self.vars["imap_host"].get().strip() or DEFAULT_IMAP_HOST,
            "imap_port": DEFAULT_IMAP_PORT,
            "poll_seconds": poll,
            "theme": self.theme_var.get(),
        }
        for key, label in (("smtp_port", "SMTP port"), ("imap_port", "IMAP port")):
            try:
                data[key] = _validate_port(self.vars[key].get(), label)
            except ValueError:
                data[key] = DEFAULT_SMTP_PORT if key == "smtp_port" else DEFAULT_IMAP_PORT
        return data

    def _on_save_settings(self):
        try:
            save_settings(self._collect_settings())
        except OSError as exc:
            self._dialog("Could not save settings", str(exc))
            return
        self._log("Settings saved to settings.json (server hosts/ports, theme, interval).", "success")

    def _on_reset_defaults(self):
        self.vars["smtp_host"].set(DEFAULT_SMTP_HOST)
        self.vars["smtp_port"].set(str(DEFAULT_SMTP_PORT))
        self.vars["imap_host"].set(DEFAULT_IMAP_HOST)
        self.vars["imap_port"].set(str(DEFAULT_IMAP_PORT))
        self._sync_connection_vars()
        self.interval_var.set("60")
        self._poll_seconds = 60
        self._set_theme("Dark")
        self._log("Server defaults restored. Press “Save settings” to persist them.", "warn")

    def _on_interval_changed(self, _value=None):
        try:
            self._poll_seconds = int(self.interval_var.get())
        except ValueError:
            self._poll_seconds = 60
        self._log(f"Auto-check interval set to {self._poll_seconds} s "
                  "(applies from the next auto-check cycle).")

    # -- notification server helpers --------------------------------------
    def _set_dot(self, key, colour):
        dot = getattr(self, "_status_dots", {}).get(key)
        if dot is not None:
            dot.configure(text_color=colour)

    @staticmethod
    def _status_colour(text):
        lowered = str(text).lower()
        if "fail" in lowered:
            return ERROR
        if "connect" in lowered or "authenticat" in lowered or "running" in lowered:
            return SUCCESS
        return MUTED

    def _set_smtp_status(self, text):
        self.smtp_status_var.set(text)
        self._set_dot("smtp", self._status_colour(text))

    def _set_imap_status(self, text):
        self.imap_status_var.set(text)
        self._set_dot("imap", self._status_colour(text))

    def _set_notify_status(self, running):
        self.notify_status_var.set("Running" if running else "Not running")
        self._set_dot("notify", SUCCESS if running else WARN)

    def _initial_notify_probe(self):
        threading.Thread(
            target=lambda: self.events.put(("notify_status", probe_notification_server())),
            daemon=True).start()
        self._log("MailDesk ready. No network operation has run yet; "
                  "the notification server is auto-started before email operations if needed.")

    def _on_check_notify(self):
        def probe():
            running = probe_notification_server(timeout=1.0)
            self.events.put(("notify_status", running))
            self.events.put(("log", (f"Notification server probe: {'running' if running else 'not running'} "
                                     f"on {NOTIFY_HOST}:{NOTIFY_PORT}.",
                                     "success" if running else "warn")))
        threading.Thread(target=probe, daemon=True).start()

    def _step_callback(self, phase):
        def _cb(step_id, status, detail=""):
            self.events.put(("step", (phase, step_id, status, detail)))
        return _cb

    def _ensure_server_worker(self, phase="pre"):
        """(Worker thread) Make sure the notify server is up; report its step."""
        self.events.put(("step", (phase, "server", "running",
                                  f"Probing {NOTIFY_HOST}:{NOTIFY_PORT}")))
        if probe_notification_server():
            self.events.put(("notify_status", True))
            self.events.put(("step", (phase, "server", "done", "Already running")))
            return
        process = ensure_notification_server()
        if process is not None:
            self.events.put(("server_started", process))
        if probe_notification_server(timeout=1.0):
            self.events.put(("notify_status", True))
            detail = "Started by MailDesk" if process is not None else "Already running"
            self.events.put(("step", (phase, "server", "done", detail)))
        else:
            self.events.put(("notify_status", False))
            self.events.put(("step", (phase, "server", "warn",
                                      "Not reachable — notifications will fail, email still proceeds")))

    def _acquire_op(self, task):
        if not self._op_lock.acquire(blocking=False):
            self.events.put(("log", ("Another operation is already running; "
                                     "this request was skipped.", "warn")))
            self.events.put(("busy", (False, "")))
            return False
        self.events.put(("busy", (True, task)))
        return True

    def _release_op(self):
        self.events.put(("busy", (False, "")))
        try:
            self._op_lock.release()
        except RuntimeError:
            pass

    # -- actions ------------------------------------------------------------
    def on_send(self):
        v = self._validate(need_recipient=True)
        if v:
            self._start("Send email", SEND_STEPS, self._send_worker, v, False)

    def on_fetch(self):
        v = self._validate()
        if v:
            self._start("Fetch latest email", FETCH_STEPS, self._fetch_worker, v, False)

    def on_send_verify(self):
        v = self._validate(need_recipient=True)
        if v:
            self._start("Send & verify pipeline", PIPELINE_STEPS, self._send_worker, v, True)

    def on_ping(self):
        self._reset_pipeline(PING_STEPS, "Ping notification server")
        self._set_busy(True, "Ping notification server")
        threading.Thread(target=self._ping_worker, daemon=True).start()

    def _start(self, task, steps, target, *args):
        self._reset_pipeline(steps, task)
        self._set_busy(True, task)
        threading.Thread(target=target, args=args, daemon=True).start()

    def _shortcut_send(self, _event=None):
        self.on_send()
        return "break"

    def _ping_worker(self):
        if not self._acquire_op("Ping notification server"):
            return
        try:
            self._ensure_server_worker()
            ok = send_notification("MailDesk ping", on_step=self._step_callback("ping"))
            self.events.put(("log", ("Notification server ping succeeded (ACK received)."
                                     if ok else "Notification server ping failed.",
                                     "success" if ok else "error")))
        finally:
            self._release_op()

    def _send_worker(self, v, then_fetch):
        if not self._acquire_op("Connecting to SMTP…"):
            return
        try:
            self._ensure_server_worker()
            self.events.put(("task", "Sending email via SMTP…"))
            self.events.put(("smtp_status", f"{v['smtp_host']}:{v['smtp_port']}"))
            metrics = send_email(v["sender_email"], v["password"], v["recipient_email"],
                                 v["subject"], v["body"], v["smtp_host"], v["smtp_port"],
                                 on_step=self._step_callback("send"))
            self.events.put(("metrics", metrics))
            if not metrics["ok"]:
                self.events.put(("smtp_status", "Last send failed"))
                self.events.put(("error", metrics["message"]))
                self.events.put(("log", ("Send failed; no verification fetch was attempted.", "warn")))
                return
            self.events.put(("smtp_status", "Connected & authenticated"))
            if then_fetch:
                self.events.put(("task", "Verifying via IMAP (fetch latest)…"))
                self._fetch_impl(v)
            else:
                self.events.put(("log", (metrics["message"], "success")))
        finally:
            self.events.put(("log", ("Operation finished.", "info")))
            self._release_op()

    def _fetch_worker(self, v, _from_pipeline=False):
        if not self._acquire_op("Fetching latest email…"):
            return
        try:
            self._ensure_server_worker()
            self._fetch_impl(v)
        finally:
            self.events.put(("log", ("Operation finished.", "info")))
            self._release_op()

    def _fetch_impl(self, v):
        self.events.put(("imap_status", f"{v['imap_host']}:{v['imap_port']}"))
        result = receive_latest_email(v["sender_email"], v["password"],
                                      v["imap_host"], v["imap_port"],
                                      on_step=self._step_callback("fetch"))
        self.events.put(("metrics", result))
        self._handle_fetch_result(result)

    def _handle_fetch_result(self, result):
        if result.get("ok"):
            self.events.put(("imap_status", "Connected & authenticated"))
        else:
            self.events.put(("imap_status", "Last fetch failed"))
            self.events.put(("error", result["message"]))
        if result.get("email"):
            self._last_message_id = result.get("message_id")
            self.events.put(("email", result["email"]))
            current_id = result.get("message_id")
            if current_id and self.last_seen_id is None:
                # First successful fetch establishes a baseline; it is not a newly arrived message.
                self.last_seen_id = current_id
                self.events.put(("log", ("Inbox baseline recorded; no push notification "
                                         "for an existing message.", "step")))
            elif current_id and current_id != self.last_seen_id:
                self.last_seen_id = current_id
                self._send_push_notification(result["email"])
            elif current_id:
                self.events.put(("log", ("No push notification: this message was already seen.", "step")))
        else:
            level = "warn" if result.get("ok") else "error"
            self.events.put(("log", (result.get("push_status", "No email available."), level)))

    def _send_push_notification(self, details):
        if plyer_notification is None:
            self.events.put(("log", ("Push notification not sent: Plyer is not installed.", "warn")))
            return
        try:
            plyer_notification.notify(
                title="New email received",
                message=(details.get("subject") or "(No subject)")[:240],
                app_name="MailDesk",
                timeout=8,
            )
            self.events.put(("log", ("OS push notification requested via Plyer for a new email.", "success")))
        except Exception as exc:
            print(f"Plyer notification error: {exc}")
            self.events.put(("error", f"Plyer notification failed: {exc}"))

    def _toggle_auto_check(self):
        self._auto_generation += 1
        generation = self._auto_generation
        if self.auto_check.get():
            v = self._validate()
            if not v:
                self.auto_check.set(False)
                return
            self.auto_check_stop.clear()
            self._poll_seconds = int(self.interval_var.get())
            self.events.put(("log", (f"Auto-check enabled every {self._poll_seconds} s; "
                                     "first check runs now.", "step")))
            threading.Thread(target=self._auto_check_loop, args=(v, generation),
                             daemon=True).start()
        else:
            self.auto_check_stop.set()
            self.events.put(("countdown", "Auto-check is off"))
            self.events.put(("log", "Auto-check disabled."))

    def _auto_check_loop(self, v, generation):
        def _active():
            return (not self.auto_check_stop.is_set() and not self._closing
                    and generation == self._auto_generation)

        while _active():
            if self._op_lock.acquire(blocking=False):
                try:
                    self.events.put(("pipeline", (FETCH_STEPS, "Auto-check — fetching latest…")))
                    self.events.put(("busy", (True, "Auto-check — fetching latest…")))
                    self._ensure_server_worker()
                    result = receive_latest_email(v["sender_email"], v["password"],
                                                  v["imap_host"], v["imap_port"],
                                                  on_step=self._step_callback("fetch"))
                    self.events.put(("metrics", result))
                    self._handle_fetch_result(result)
                finally:
                    self.events.put(("busy", (False, "")))
                    try:
                        self._op_lock.release()
                    except RuntimeError:
                        pass
            else:
                self.events.put(("log", ("Auto-check skipped: another operation is running.", "warn")))
            remaining = self._poll_seconds
            while _active() and remaining > 0:
                self.events.put(("countdown", f"Next auto-check in {remaining} s"))
                time.sleep(1)
                remaining -= 1

    def on_generate_accounts(self):
        self._dialog(
            "Temporary test accounts",
            "Create two disposable Ethereal test accounts? Credentials will be stored "
            "unencrypted in identities.json for testing only.",
            confirm=True, callback=self._generate_accounts_start)

    def _generate_accounts_start(self):
        self._reset_pipeline(ACCOUNT_STEPS, "Creating Ethereal test accounts")
        self._set_busy(True, "Creating Ethereal test accounts")
        threading.Thread(target=self._generate_accounts_worker, daemon=True).start()

    def _generate_accounts_worker(self):
        if not self._acquire_op("Creating Ethereal test accounts"):
            return
        try:
            created, failures = [], []
            for _ in range(2):
                try:
                    created.append(create_ethereal_account(
                        on_step=self._step_callback("account")))
                except Exception as exc:  # keep any account that did succeed
                    failures.append(str(exc))
            if created:
                self.events.put(("accounts", created[0]))
                self.events.put(("log", (f"Created {len(created)} Ethereal account(s): "
                                         + ", ".join(a.get("user", "?") for a in created), "success")))
            for failure in failures:
                self.events.put(("error", f"Ethereal account creation failed: {failure}"))
            if failures and created:
                self.events.put(("log", ("Partial success: the created account above was "
                                         "saved and filled in.", "warn")))
            self.events.put(("log", ("Ethereal captures outgoing test messages in the sender "
                                     "account; use Fetch latest on the sender to inspect one.", "step")))
        finally:
            self.events.put(("log", ("Operation finished.", "info")))
            self._release_op()

    # -- log actions ---------------------------------------------------------
    def _clear_log(self):
        self.log.configure(state="normal")
        self.log.delete("0.0", "end")
        self.log.configure(state="disabled")
        mini = getattr(self, "mini_log", None)
        if mini is not None:
            mini.configure(state="normal")
            mini.delete("0.0", "end")
            mini.configure(state="disabled")
        self._log("Log cleared.")

    def _copy_log(self):
        text = self.log.get("0.0", "end").strip()
        self.clipboard_clear()
        self.clipboard_append(text)
        self._log("Log copied to clipboard.", "success")

    def _save_log(self):
        path = filedialog.asksaveasfilename(
            title="Save activity log", defaultextension=".txt",
            initialfile="MailDesk_activity.log",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
        if not path:
            return
        try:
            Path(path).write_text(self.log.get("0.0", "end"), encoding="utf-8")
        except OSError as exc:
            self._log(f"Could not save log: {exc}", "error")
            return
        self._log(f"Log saved to {path}", "success")

    # -- shutdown -------------------------------------------------------------
    def _on_close(self):
        self._closing = True
        self._auto_generation += 1
        self.auto_check_stop.set()
        try:
            save_settings(self._collect_settings())
        except Exception:
            pass
        # Stop only the child process started by this GUI instance; never stop an external server.
        if self.server_process is not None and self.server_process.poll() is None:
            try:
                self.server_process.terminate()
                self.server_process.wait(timeout=2)
            except Exception:
                try:
                    self.server_process.kill()
                except Exception:
                    pass
        self.destroy()


def main():
    app = EmailClientApp()
    app.mainloop()


if __name__ == "__main__":
    main()
