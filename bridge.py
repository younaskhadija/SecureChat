"""
WebSocket Bridge — connects the existing TCP chat server to the web frontend.

Flow:
  Browser  <--WebSocket-->  bridge.py  <--TCP-->  server.py

Run:
    pip install websockets cryptography
    python bridge.py
Then open index.html in your browser.
"""

import asyncio
import json
import websockets
import socket as raw_socket
import threading
import os
import base64
import time

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend

CHAT_SERVER_HOST = "127.0.0.1"
CHAT_SERVER_PORT = 5555
WS_PORT = 8765


def generate_rsa_key():
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )


def public_key_to_pem(private_key):
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def load_public_key(pem_str):
    return serialization.load_pem_public_key(pem_str.encode(), backend=default_backend())


def encrypt_message(message: str, recipient_pub_key, private_key):
    aes_key = os.urandom(32)
    iv = os.urandom(12)
    aesgcm = AESGCM(aes_key)
    ct_with_tag = aesgcm.encrypt(iv, message.encode(), None)
    ciphertext = ct_with_tag[:-16]
    tag = ct_with_tag[-16:]

    encrypted_key = recipient_pub_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA1()),
            algorithm=hashes.SHA1(),
            label=None
        )
    )
    return {
        "encrypted_msg": base64.b64encode(ciphertext).decode(),
        "encrypted_key": base64.b64encode(encrypted_key).decode(),
        "iv": base64.b64encode(iv).decode(),
        "tag": base64.b64encode(tag).decode(),
    }


def decrypt_message(data: dict, private_key):
    ciphertext = base64.b64decode(data["encrypted_msg"])
    encrypted_key = base64.b64decode(data["encrypted_key"])
    iv = base64.b64decode(data["iv"])
    tag = base64.b64decode(data["tag"])

    aes_key = private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA1()),
            algorithm=hashes.SHA1(),
            label=None
        )
    )
    aesgcm = AESGCM(aes_key)
    plaintext = aesgcm.decrypt(iv, ciphertext + tag, None)
    return plaintext.decode()


class BridgeSession:
    def __init__(self, websocket):
        self.ws = websocket
        self.tcp_sock = None
        self.private_key = generate_rsa_key()
        self.public_keys = {}   # username -> public key object
        self.username = None
        self.loop = asyncio.get_event_loop()

    def tcp_connect(self):
        s = raw_socket.socket(raw_socket.AF_INET, raw_socket.SOCK_STREAM)
        s.connect((CHAT_SERVER_HOST, CHAT_SERVER_PORT))
        self.tcp_sock = s

    def tcp_send(self, data: dict):
        msg = json.dumps(data).encode()
        self.tcp_sock.sendall(msg)

    def tcp_recv_thread(self):
        """Runs in a background thread; forwards TCP messages to WebSocket."""
        buf = b""
        while True:
            try:
                chunk = self.tcp_sock.recv(65536)
                if not chunk:
                    break
                buf += chunk
                # Try to parse one or more JSON objects from the buffer
                while buf:
                    try:
                        msg, idx = json.JSONDecoder().raw_decode(buf.decode(errors="replace"))
                        buf = buf[idx:].lstrip()
                        asyncio.run_coroutine_threadsafe(
                            self.handle_tcp_message(msg), self.loop
                        )
                    except json.JSONDecodeError:
                        break
            except Exception as e:
                print(f"[BRIDGE] TCP recv error: {e}")
                break
        asyncio.run_coroutine_threadsafe(
            self.ws.close(), self.loop
        )

    async def handle_tcp_message(self, msg: dict):
        """Processes a message from the TCP server and forwards to browser."""
        msg_type = msg.get("type", "")

        if msg_type == "users_list":
            await self.ws.send(json.dumps(msg))

        elif msg_type == "public_key":
            user = msg["user"]
            try:
                self.public_keys[user] = load_public_key(msg["public_key"])
            except Exception:
                pass
            await self.ws.send(json.dumps({
                "type": "public_key_received",
                "user": user
            }))

        elif msg_type == "chat":
            sender = msg.get("from", "?")
            if "encrypted_msg" in msg:
                try:
                    t0 = time.perf_counter()
                    plaintext = decrypt_message(msg, self.private_key)
                    elapsed = round((time.perf_counter() - t0) * 1000, 2)
                    await self.ws.send(json.dumps({
                        "type": "message",
                        "from": sender,
                        "text": plaintext,
                        "encrypted": True,
                        "decrypt_ms": elapsed
                    }))
                except Exception as e:
                    await self.ws.send(json.dumps({
                        "type": "message",
                        "from": sender,
                        "text": f"[Decryption failed: {e}]",
                        "encrypted": True,
                        "decrypt_ms": 0
                    }))
            elif "plain_message" in msg:
                await self.ws.send(json.dumps({
                    "type": "message",
                    "from": sender,
                    "text": msg["plain_message"],
                    "encrypted": False,
                    "decrypt_ms": 0
                }))

        elif msg_type == "error":
            await self.ws.send(json.dumps(msg))

    async def handle_ws_message(self, raw: str):
        """Processes a message from the browser and acts on it."""
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return

        action = data.get("action", "")

        if action == "register":
            self.username = data["username"]
            self.tcp_connect()
            reg = {
                "username": self.username,
                "public_key": public_key_to_pem(self.private_key)
            }
            self.tcp_send(reg)
            # Read registration OK
            resp_raw = self.tcp_sock.recv(4096)
            # Start background TCP reader
            t = threading.Thread(target=self.tcp_recv_thread, daemon=True)
            t.start()
            await self.ws.send(json.dumps({"type": "registered", "username": self.username}))

        elif action == "send_encrypted":
            recipient = data["to"]
            text = data["text"]
            if recipient not in self.public_keys:
                # Request public key first
                self.tcp_send({"type": "get_public_key", "user": recipient})
                await asyncio.sleep(0.6)
            if recipient not in self.public_keys:
                await self.ws.send(json.dumps({"type": "error", "message": f"Could not get {recipient}'s public key"}))
                return
            t0 = time.perf_counter()
            enc = encrypt_message(text, self.public_keys[recipient], self.private_key)
            elapsed = round((time.perf_counter() - t0) * 1000, 2)
            payload = {"type": "chat", "to": recipient, **enc}
            self.tcp_send(payload)
            await self.ws.send(json.dumps({
                "type": "sent",
                "to": recipient,
                "text": text,
                "encrypted": True,
                "encrypt_ms": elapsed
            }))

        elif action == "send_plain":
            recipient = data["to"]
            text = data["text"]
            self.tcp_send({"type": "chat", "to": recipient, "plain_message": text})
            await self.ws.send(json.dumps({
                "type": "sent",
                "to": recipient,
                "text": text,
                "encrypted": False,
                "encrypt_ms": 0
            }))

        elif action == "get_users":
            self.tcp_send({"type": "get_users"})

        elif action == "get_public_key":
            self.tcp_send({"type": "get_public_key", "user": data["user"]})


async def ws_handler(websocket):
    session = BridgeSession(websocket)
    print(f"[BRIDGE] Browser connected from {websocket.remote_address}")
    try:
        async for raw in websocket:
            await session.handle_ws_message(raw)
    except websockets.exceptions.ConnectionClosed:
        pass
    finally:
        if session.tcp_sock:
            try:
                session.tcp_sock.close()
            except Exception:
                pass
        print(f"[BRIDGE] Browser disconnected ({session.username})")


async def main():
    print("=" * 45)
    print("  WebSocket Bridge  —  Secure Chat")
    print("=" * 45)
    print(f"  TCP server : {CHAT_SERVER_HOST}:{CHAT_SERVER_PORT}")
    print(f"  WebSocket  : ws://localhost:{WS_PORT}")
    print(f"  Open       : index.html in your browser")
    print("=" * 45)
    async with websockets.serve(ws_handler, "localhost", WS_PORT):
        await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(main())
