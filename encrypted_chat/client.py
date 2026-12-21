import argparse
import getpass
import os
import socket
import threading

from common import MAX_TEXT, client_handshake


def receive(channel):
    try:
        while True:
            print(channel.recv())
    except Exception:
        print("Disconnected. (Wrong passphrase or server stopped?)")
        os._exit(1)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5000)
    args = p.parse_args()
    name = input("Username: ").strip()
    passphrase = os.environ.get("CHAT_KEY") or getpass.getpass("Shared passphrase: ")

    with socket.create_connection((args.host, args.port), timeout=15) as sock:
        channel = client_handshake(sock, passphrase)
        channel.send(name)
        sock.settimeout(None)
        threading.Thread(target=receive, args=(channel,), daemon=True).start()
        print("Type a message and press Enter. /quit to leave.")
        try:
            while (text := input()) != "/quit":
                if text:
                    channel.send(text[:MAX_TEXT])
        except (KeyboardInterrupt, EOFError, OSError):
            pass


if __name__ == "__main__":
    main()
