"""Shared crypto and framing: AES-256-GCM over length-prefixed TCP."""
import os
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAX_FRAME = 16384
MAX_TEXT = 2000


def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("connection closed")
        data += chunk
    return data


def send_frame(sock, data):
    sock.sendall(struct.pack("!I", len(data)) + data)


def recv_frame(sock):
    (length,) = struct.unpack("!I", recv_exact(sock, 4))
    if length > MAX_FRAME:
        raise ValueError("frame too large")
    return recv_exact(sock, length)


def master_key(passphrase, salt):
    """Slow KDF, so guessing the passphrase is expensive."""
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(passphrase.encode())


class Channel:
    """One key per direction. The IV is a message counter, so it never repeats
    under a key, and replayed or reordered messages fail to decrypt."""

    def __init__(self, sock, master, randoms, is_server):
        def derive(label):
            key = HKDF(hashes.SHA256(), 32, salt=randoms, info=label).derive(master)
            return AESGCM(key)

        c2s, s2c = derive(b"client->server"), derive(b"server->client")
        self.tx, self.rx = (s2c, c2s) if is_server else (c2s, s2c)
        self.sock = sock
        self.tx_count = self.rx_count = 0

    def send(self, text):
        iv = self.tx_count.to_bytes(12, "big")
        self.tx_count += 1
        send_frame(self.sock, self.tx.encrypt(iv, text.encode(), None))

    def recv(self):
        iv = self.rx_count.to_bytes(12, "big")
        data = self.rx.decrypt(iv, recv_frame(self.sock), None)
        self.rx_count += 1
        return data.decode()


def server_handshake(sock, master, salt):
    server_random = os.urandom(16)
    send_frame(sock, salt + server_random)
    client_random = recv_frame(sock)
    if len(client_random) != 16:
        raise ValueError("bad handshake")
    return Channel(sock, master, server_random + client_random, is_server=True)


def client_handshake(sock, passphrase):
    hello = recv_frame(sock)
    if len(hello) != 32:
        raise ValueError("bad handshake")
    salt, server_random = hello[:16], hello[16:]
    client_random = os.urandom(16)
    send_frame(sock, client_random)
    return Channel(sock, master_key(passphrase, salt), server_random + client_random,
                   is_server=False)
