# SecureChat — End-to-End Encrypted Chat Application

A real-time multi-client encrypted chat application built from scratch in Python.

## Features
- RSA-2048 for secure key exchange
- AES-256-GCM for message encryption/decryption
- True end-to-end encryption — server forwards messages without reading them
- Per-session RSA keypair generation
- WebSocket bridge connecting TCP server to browser frontend
- WhatsApp-inspired UI with glassmorphism design
- Built-in performance tracking (encrypt/decrypt time in milliseconds)

## Tech Stack
- Python (socket, threading, asyncio, websockets, cryptography)
- Vanilla HTML, CSS, JavaScript
- No heavy frameworks

## How to Run
1. Install dependencies: pip install websockets cryptography
2. Start the server: python server.py
3. Start the bridge: python bridge.py
4. Open index.html in your browser

## Course
Information Security — FAST National University (NUCES)
