# Encrypted Chat App

## Run (Python 3.8+)
    pip install -r requirements.txt
    python server.py        # terminal 1
    python client.py        # terminals 2, 3, ...

Use the same passphrase (12+ characters) everywhere. Across a LAN, start the
server with `--host 0.0.0.0` and clients with `--host <server IP>`.

## How it meets the brief
| Requirement | Implementation |
|---|---|
| TCP sockets | 4-byte length prefix, then the data |
| AES encryption | AES-256-GCM (secrecy and tamper detection) |
| Key handling | Pre-shared passphrase, scrypt, then HKDF session keys |
| Safe IV usage | Per-direction keys with a message counter as IV |
| Multiple clients | A reader and a writer thread per client |
| Logging | Joins, sender names and disconnects in `chat.log`, never message text; owner-only, kept 7 days |

## Handshake
1. Server sends a salt and a random value.
2. Client sends its own random value.
3. Both derive fresh keys for this connection.
4. Client sends its username, encrypted. A wrong passphrase fails here.

## Limitations
- Not end-to-end: the server decrypts, logs and re-encrypts messages.
- On Windows, restrict access to `chat.log` with NTFS permissions.
- No forward secrecy: a leaked passphrase exposes recorded traffic.
  An ephemeral X25519 key exchange would fix this.
- Everyone shares one passphrase, so usernames are not proof of identity.
- For learning, not for real sensitive data.
