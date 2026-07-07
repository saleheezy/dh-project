"""
chat_client.py — Encrypted chat client (Layer 3 application).

Connects to chat_server.py on localhost, performs a Diffie-Hellman key
exchange, derives a shared symmetric key, and exchanges encrypted
messages until either side types 'quit'.

Usage:
    python app/chat_client.py            # uses classical DH (cipher.py)
    python app/chat_client.py --ecdh     # uses the ECDH enhancement
"""

import socket
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import cipher
import enhanced

HOST = "127.0.0.1"
PORT = 65432


def recv_line(conn) -> bytes:
    """Read a newline-terminated message from the socket."""
    data = b""
    while not data.endswith(b"\n"):
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
    return data.rstrip(b"\n")


def run(use_ecdh: bool):
    module = enhanced if use_ecdh else cipher
    label = "ECDH" if use_ecdh else "Classical DH"

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((HOST, PORT))
        print(f"[client] Using {label}. Connected to server.")

        # --- Diffie-Hellman key exchange ---
        my_priv = module.generate_private_key()
        my_pub = module.compute_public_key(my_priv)

        their_raw = recv_line(s).decode()
        if use_ecdh:
            tx, ty = their_raw.split(",")
            their_pub = (int(tx), int(ty))
            x, y = my_pub
            s.sendall(f"{x},{y}\n".encode())
        else:
            their_pub = int(their_raw)
            s.sendall(f"{my_pub}\n".encode())

        shared_key = module.compute_shared_secret(their_pub, my_priv)
        print("[client] Shared key established.")

        # --- Encrypted chat loop ---
        while True:
            msg = input("[client] > ")
            enc_msg = cipher.encrypt(shared_key, msg.encode())
            s.sendall(enc_msg.hex().encode() + b"\n")
            if msg.strip().lower() == "quit":
                break

            enc = recv_line(s)
            if not enc:
                break
            reply = cipher.decrypt(shared_key, bytes.fromhex(enc.decode()))
            print(f"[server] {reply.decode(errors='replace')}")
            if reply.decode(errors="replace").strip().lower() == "quit":
                break


if __name__ == "__main__":
    run(use_ecdh="--ecdh" in sys.argv)
