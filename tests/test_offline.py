"""Offline tests for MailDesk.

These tests never contact Ethereal (or any mail server). The notification
server test uses a throwaway loopback port. Run either way:

    python tests/test_offline.py
    python -m pytest tests/          (if pytest is installed)
"""
import email as email_pkg
import json
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import email_client_gui as app
import notification_server as notify_mod
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_extract_message_body_plain():
    msg = email_pkg.message_from_bytes(
        b"From: a@b.c\r\nSubject: Hi\r\n\r\nBody text")
    assert app.extract_message_body(msg) == "Body text"


def test_extract_message_body_multipart_skips_attachment():
    mime = MIMEMultipart()
    mime.attach(MIMEText("plain hello", "plain", "utf-8"))
    parsed = email_pkg.message_from_bytes(mime.as_bytes())
    assert app.extract_message_body(parsed) == "plain hello"


def test_network_metrics_measures_nested_imap_payloads():
    metrics = app.NetworkMetrics()
    metrics.record([b"1 FETCH", (b"12 (RFC822)", b"a" * 100)])
    metrics.record("ok")
    assert metrics.packets == 2
    assert metrics.bytes == len(b"1 FETCH") + len(b"12 (RFC822)") + 100 + 2


def test_validate_port():
    assert app._validate_port("587", "SMTP port") == 587
    for bad in ("abc", "0", "70000", ""):
        try:
            app._validate_port(bad, "SMTP port")
        except ValueError:
            pass
        else:
            raise AssertionError(f"port {bad!r} should be rejected")


def test_email_sanity_check():
    assert app.is_plausible_email("student@alexu.edu.eg")
    assert not app.is_plausible_email("not-an-email")
    assert not app.is_plausible_email("")


def test_settings_roundtrip_and_defaults(tmp_path=None):
    own_tmp = tmp_path is None
    tmp_path = tmp_path or Path(tempfile.mkdtemp())
    missing = tmp_path / "missing.json"
    assert app.load_settings(missing)["smtp_port"] == 587
    target = tmp_path / "settings.json"
    data = {
        "smtp_host": "smtp.example.test", "smtp_port": 465,
        "imap_host": "imap.example.test", "imap_port": 993,
        "poll_seconds": 30, "theme": "Light", "ignored": 1,
    }
    app.save_settings(data, target)
    loaded = app.load_settings(target)
    assert loaded["smtp_host"] == "smtp.example.test"
    assert loaded["smtp_port"] == 465
    assert loaded["poll_seconds"] == 30
    assert loaded["theme"] == "Light"
    assert "ignored" not in loaded
    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{nope", encoding="utf-8")
    assert app.load_settings(corrupt)["poll_seconds"] == 60
    _ = own_tmp


def test_send_email_rejects_unsupported_port_without_network():
    steps = []
    result = app.send_email(
        "sender@ethereal.email", "secret", "rcpt@example.com", "Hi", "Body",
        smtp_host="127.0.0.1", smtp_port=25, notify=False,
        on_step=lambda s, st, d="": steps.append((s, st, d)))
    assert result["ok"] is False
    assert "465" in result["message"] and "587" in result["message"]
    assert any(s == "smtp_connect" and st == "failed" for s, st, _ in steps)


def test_receive_rejects_unsupported_port_without_network():
    steps = []
    result = app.receive_latest_email(
        "sender@ethereal.email", "secret",
        imap_host="127.0.0.1", imap_port=12345, notify=False,
        on_step=lambda s, st, d="": steps.append((s, st, d)))
    assert result["ok"] is False
    assert "993" in result["message"] and "143" in result["message"]
    assert any(s == "imap_connect" and st == "failed" for s, st, _ in steps)


def test_connection_choice_labels():
    assert app.EmailClientApp._conn_label(app.SMTP_CONN_CHOICES, "465") == "Implicit TLS (465)"
    assert app.EmailClientApp._conn_label(app.SMTP_CONN_CHOICES, "587") == "STARTTLS (587)"
    assert app.EmailClientApp._conn_label(app.IMAP_CONN_CHOICES, "993") == "SSL/TLS implicit (993)"
    assert app.EmailClientApp._conn_label(app.IMAP_CONN_CHOICES, "143") == "STARTTLS (143)"
    # Regression: the label does not start with the port number.
    assert app.smtp_port_for_choice("Implicit TLS (465)") == "465"
    assert app.smtp_port_for_choice("STARTTLS (587)") == "587"
    assert app.imap_port_for_choice("STARTTLS (143)") == "143"
    assert app.imap_port_for_choice("SSL/TLS implicit (993)") == "993"


def test_create_ethereal_account_with_fake_api():
    class FakeRequestException(Exception):
        pass

    class FakeResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return {
                "user": "fakeabc@ethereal.email", "pass": "fake-pass",
                "smtp": {"host": "smtp.ethereal.email", "port": 587},
                "imap": {"host": "imap.ethereal.email", "port": 993},
            }

    fake_requests = SimpleNamespace(
        RequestException=FakeRequestException,
        post=lambda *a, **k: FakeResponse())
    steps = []
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "identities.json"
        with mock.patch.object(app, "requests", fake_requests), \
                mock.patch.object(app, "IDENTITIES_FILE", target):
            account = app.create_ethereal_account(
                on_step=lambda s, st, d="": steps.append((s, st)))
        saved = json.loads(target.read_text(encoding="utf-8"))
    assert account["user"] == "fakeabc@ethereal.email"
    assert saved[0]["pass"] == "fake-pass"
    assert ("account_api", "done") in steps
    assert ("account_save", "done") in steps


def test_notification_roundtrip_and_probe():
    port = _free_port()
    assert app.probe_notification_server(port=port, timeout=0.3) is False
    server = notify_mod.NotificationServer("127.0.0.1", port)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        for _ in range(20):
            if app.probe_notification_server(port=port, timeout=0.3):
                break
            time.sleep(0.1)
        steps = []
        ok = app.send_notification(
            "offline test ping", port=port, timeout=3,
            on_step=lambda s, st, d="": steps.append((s, st)))
        assert ok is True
        assert ("notify", "done") in steps
    finally:
        server.stop()
        thread.join(timeout=3)
    assert not thread.is_alive()


def test_notification_unreachable_returns_false():
    steps = []
    ok = app.send_notification(
        "nobody is listening", port=_free_port(), timeout=0.5,
        on_step=lambda s, st, d="": steps.append((s, st)))
    assert ok is False
    assert ("notify", "failed") in steps


TESTS = [
    test_extract_message_body_plain,
    test_extract_message_body_multipart_skips_attachment,
    test_network_metrics_measures_nested_imap_payloads,
    test_validate_port,
    test_email_sanity_check,
    test_settings_roundtrip_and_defaults,
    test_send_email_rejects_unsupported_port_without_network,
    test_receive_rejects_unsupported_port_without_network,
    test_connection_choice_labels,
    test_create_ethereal_account_with_fake_api,
    test_notification_roundtrip_and_probe,
    test_notification_unreachable_returns_false,
]


if __name__ == "__main__":
    for test in TESTS:
        test()
        print(f"PASS {test.__name__}")
    print(f"\nAll {len(TESTS)} offline tests passed.")
