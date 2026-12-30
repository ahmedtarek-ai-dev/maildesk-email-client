"""Local TCP notification server for the email client.

Run separately with: python notification_server.py
The server prints each received message with a timestamp and replies with ACK.
"""
import socket
import threading
from datetime import datetime

HOST = "127.0.0.1"
PORT = 9999


class NotificationServer:
    def __init__(self, host=HOST, port=PORT):
        self.host = host
        self.port = int(port)
        self._stop = threading.Event()
        self._socket = None

    def serve_forever(self):
        """Accept one short notification per TCP connection."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
                self._socket = server
                server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                server.bind((self.host, self.port))
                server.listen(10)
                server.settimeout(0.5)
                print(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] "
                      f"Notification server listening on {self.host}:{self.port}")
                while not self._stop.is_set():
                    try:
                        conn, address = server.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        if self._stop.is_set():
                            break
                        raise
                    with conn:
                        conn.settimeout(0.5)
                        chunks = []
                        while not self._stop.is_set():
                            try:
                                chunk = conn.recv(4096)
                                if not chunk:
                                    break
                                chunks.append(chunk)
                                # Notifications are short; one complete client send is enough.
                                if b"\n" in chunk:
                                    break
                            except socket.timeout:
                                # Check the stop flag on every timeout so shutdown is responsive.
                                if self._stop.is_set():
                                    break
                                continue
                        message = b"".join(chunks).decode("utf-8", errors="replace").strip()
                        if message:
                            print(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] "
                                  f"{address[0]}:{address[1]} | {message}", flush=True)
                            try:
                                conn.sendall(b"ACK")
                            except OSError as exc:
                                print(f"Could not send ACK: {exc}")
        except OSError as exc:
            if not self._stop.is_set():
                print(f"Notification server error: {exc}")
        finally:
            self._socket = None
            print("Notification server stopped.")

    def stop(self):
        self._stop.set()
        # The accept timeout and recv timeout also guarantee bounded shutdown.
        if self._socket is not None:
            try:
                self._socket.close()
            except OSError:
                pass


if __name__ == "__main__":
    service = NotificationServer()
    try:
        service.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping notification server...")
        service.stop()
