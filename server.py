import socket
import threading
import json
import sys

class ChatServer:
    def __init__(self, port=5555):
        self.port = port
        self.clients = {}        # username -> socket
        self.public_keys = {}    # username -> public_key_str
        self.clients_mutex = threading.Lock()

        self.server_fd = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_fd.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        try:
            self.server_fd.bind(('', port))
        except OSError as e:
            print(f"[SERVER] Failed to bind to port {port}: {e}")
            sys.exit(1)

        try:
            self.server_fd.listen(10)
        except OSError as e:
            print(f"[SERVER] Failed to listen: {e}")
            sys.exit(1)

    def start(self):
        print("\n========================================")
        print("SECURE CHAT SERVER")
        print("========================================")
        print(f"[SERVER] Listening on port {self.port}")
        print("[SERVER] Server started successfully!")
        print("========================================\n")

        while True:
            try:
                client_fd, _ = self.server_fd.accept()
            except OSError:
                print("[SERVER] Failed to accept connection")
                continue
            t = threading.Thread(target=self.handle_client, args=(client_fd,), daemon=True)
            t.start()

    def handle_client(self, client_fd):
        username = ""
        try:
            # Receive registration
            data = client_fd.recv(65536)
            if not data:
                client_fd.close()
                return

            reg = json.loads(data.decode())
            username = reg["username"]
            pub_key = reg["public_key"]

            with self.clients_mutex:
                self.clients[username] = client_fd
                self.public_keys[username] = pub_key

            print(f"[SERVER] User '{username}' registered")
            print(f"[SERVER] Total users online: {len(self.clients)}")

            # Send OK response
            response = json.dumps({"status": "ok"})
            client_fd.sendall(response.encode())

            # Send user list to the new client
            self.send_user_list(client_fd)

            # Broadcast updated user list to all clients
            self.broadcast_user_list()

            # Main message loop
            while True:
                data = client_fd.recv(65536)
                if not data:
                    break

                try:
                    message = json.loads(data.decode())

                    if message.get("type") == "chat":
                        recipient = message["to"]

                        with self.clients_mutex:
                            if recipient in self.clients:
                                forward = {
                                    "type": "chat",
                                    "from": username
                                }

                                if "encrypted_msg" in message:
                                    forward["encrypted_msg"] = message["encrypted_msg"]
                                    forward["encrypted_key"] = message["encrypted_key"]
                                    forward["iv"] = message["iv"]
                                    forward["tag"] = message["tag"]

                                    forward_str = json.dumps(forward)
                                    self.clients[recipient].sendall(forward_str.encode())

                                    print(f"\n[SERVER] 📨 MESSAGE FORWARDED:")
                                    print(f"   From: {username}")
                                    print(f"   To: {recipient}")
                                    print(f"   Type: ENCRYPTED (🔒 Server cannot read)")
                                    print(f"   Encrypted size: {len(forward_str)} bytes")

                                elif "plain_message" in message:
                                    forward["plain_message"] = message["plain_message"]

                                    forward_str = json.dumps(forward)
                                    self.clients[recipient].sendall(forward_str.encode())

                                    print(f"\n[SERVER] 📨 MESSAGE FORWARDED:")
                                    print(f"   From: {username}")
                                    print(f"   To: {recipient}")
                                    print(f"   Type: PLAIN TEXT (⚠️ Not secure)")
                            else:
                                error = {
                                    "type": "error",
                                    "message": f"User {recipient} is not online"
                                }
                                client_fd.sendall(json.dumps(error).encode())
                                print(f"[SERVER] ❌ User {recipient} not found")

                    elif message.get("type") == "get_users":
                        self.send_user_list(client_fd)

                    elif message.get("type") == "get_public_key":
                        requested_user = message["user"]
                        with self.clients_mutex:
                            if requested_user in self.public_keys:
                                resp = {
                                    "type": "public_key",
                                    "user": requested_user,
                                    "public_key": self.public_keys[requested_user]
                                }
                                client_fd.sendall(json.dumps(resp).encode())
                                print(f"[SERVER] 🔑 Sent public key of '{requested_user}' to '{username}'")
                            else:
                                error = {
                                    "type": "error",
                                    "message": f"User {requested_user} not found"
                                }
                                client_fd.sendall(json.dumps(error).encode())

                except (json.JSONDecodeError, KeyError) as e:
                    print(f"[SERVER] JSON parse error: {e}")

        except Exception as e:
            print(f"[SERVER] Error handling client: {e}")

        # Cleanup on disconnect
        with self.clients_mutex:
            self.clients.pop(username, None)
            self.public_keys.pop(username, None)

        client_fd.close()
        print(f"\n[SERVER] User '{username}' disconnected")
        print(f"[SERVER] Total users online: {len(self.clients)}")

        self.broadcast_user_list()

    def send_user_list(self, client_fd):
        with self.clients_mutex:
            user_list = list(self.clients.keys())

        response = json.dumps({
            "type": "users_list",
            "users": user_list
        })
        client_fd.sendall(response.encode())

    def broadcast_user_list(self):
        with self.clients_mutex:
            user_list = list(self.clients.keys())
            response = json.dumps({
                "type": "users_list",
                "users": user_list
            })
            response_bytes = response.encode()
            for uname, fd in self.clients.items():
                try:
                    fd.sendall(response_bytes)
                except Exception:
                    pass

    def __del__(self):
        try:
            self.server_fd.close()
        except Exception:
            pass


def main():
    server = ChatServer(5555)
    server.start()


if __name__ == "__main__":
    main()
