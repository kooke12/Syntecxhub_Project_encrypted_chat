import argparse
import getpass
import logging
import os
from logging.handlers import TimedRotatingFileHandler
import queue
import re
import socket
import threading

from common import MAX_TEXT, master_key, server_handshake

clients = {}  # username -> outgoing queue
lock = threading.Lock()
log = logging.getLogger("chat")


def drop(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def broadcast(text):
    with lock:
        for outbox, sock in clients.values():
            try:
                outbox.put_nowait(text)
            except queue.Full:  # too slow: disconnect it, don't stall others
                drop(sock)


def writer(channel, outbox):
    """Only this thread sends on the channel, so the IV counter is safe."""
    try:
        while (text := outbox.get()) is not None:
            channel.send(text)
    except OSError:
        drop(channel.sock)


def handle(sock, addr, master, salt):
    name = outbox = None
    with sock:
        try:
            sock.settimeout(15)
            channel = server_handshake(sock, master, salt)
            wanted = channel.recv()  # fails if the passphrase is wrong
            if not re.fullmatch(r"\w{1,20}", wanted):
                channel.send("Invalid username (letters, digits, _; max 20).")
                return
            with lock:
                if wanted in clients:
                    channel.send("That username is taken.")
                    return
                name, outbox = wanted, queue.Queue(maxsize=100)
                clients[name] = (outbox, sock)
            sock.settimeout(None)
            threading.Thread(target=writer, args=(channel, outbox), daemon=True).start()
            log.info("JOIN %s %s", name, addr)
            broadcast(f"* {name} joined")
            while True:
                text = channel.recv()[:MAX_TEXT]
                text = "".join(c for c in text if c.isprintable())
                if text:
                    log.info("MSG from %s", name)  # never log content
                    broadcast(f"{name}: {text}")
        except Exception as e:  # one bad client must not affect the rest
            log.info("DISCONNECT %s %s (%s)", name or "?", addr, type(e).__name__)
        finally:
            if name:
                with lock:
                    clients.pop(name, None)
                try:
                    outbox.put_nowait(None)
                except queue.Full:
                    pass
                broadcast(f"* {name} left")


def setup_logging():
    """Owner-only log file, rotated daily and kept for 7 days."""
    os.umask(0o077)  # new and rotated files are private (Linux/macOS)
    file_log = TimedRotatingFileHandler("chat.log", when="midnight",
                                        backupCount=7, encoding="utf-8")
    os.chmod("chat.log", 0o600)  # also fix a file created earlier
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s",
                        handlers=[file_log, logging.StreamHandler()])


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5000)
    args = p.parse_args()
    setup_logging()
    passphrase = os.environ.get("CHAT_KEY") or getpass.getpass("Shared passphrase: ")
    if len(passphrase) < 12:
        raise SystemExit("Use a passphrase of at least 12 characters.")
    salt = os.urandom(16)
    master = master_key(passphrase, salt)

    with socket.create_server((args.host, args.port)) as server:
        server.settimeout(1)  # lets Ctrl+C work on Windows
        log.info("Listening on %s:%d", args.host, args.port)
        try:
            while True:
                try:
                    sock, addr = server.accept()
                except TimeoutError:
                    continue
                threading.Thread(target=handle, args=(sock, addr, master, salt),
                                 daemon=True).start()
        except KeyboardInterrupt:
            log.info("Server stopped")


if __name__ == "__main__":
    main()
