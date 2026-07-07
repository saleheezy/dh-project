"""
chat_server.py — Encrypted chat server (Layer 3 application).

Listens on localhost, performs a Diffie-Hellman key exchange with a
connecting client, derives a shared symmetric key, and then exchanges
encrypted messages until either side types 'quit'.

Usage:
    python app/chat_server.py            # uses classical DH (cipher.py)
    python app/chat_server.py --ecdh     # uses the ECDH enhancement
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
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen(1)
        print(f"[server] Using {label}. Waiting for a client on {HOST}:{PORT} ...")
        conn, addr = s.accept()
        with conn:
            print(f"[server] Connected by {addr}")

            # --- Diffie-Hellman key exchange ---
            my_priv = module.generate_private_key()
            my_pub = module.compute_public_key(my_priv)

            if use_ecdh:
                x, y = my_pub
                conn.sendall(f"{x},{y}\n".encode())
                their_raw = recv_line(conn).decode()
                tx, ty = their_raw.split(",")
                their_pub = (int(tx), int(ty))
            else:
                conn.sendall(f"{my_pub}\n".encode())
                their_raw = recv_line(conn).decode()
                their_pub = int(their_raw)

            shared_key = module.compute_shared_secret(their_pub, my_priv)
            print("[server] Shared key established.")

            # --- Encrypted chat loop ---
            while True:
                enc = recv_line(conn)
                if not enc:
                    break
                msg = cipher.decrypt(shared_key, bytes.fromhex(enc.decode()))
                print(f"[client] {msg.decode(errors='replace')}")
                if msg.decode(errors="replace").strip().lower() == "quit":
                    break

                reply = input("[server] > ")
                enc_reply = cipher.encrypt(shared_key, reply.encode())
                conn.sendall(enc_reply.hex().encode() + b"\n")
                if reply.strip().lower() == "quit":
                    break


if __name__ == "__main__":
    run(use_ecdh="--ecdh" in sys.argv)
