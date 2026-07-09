"""
live_app.py — Live encryption app for text and images.

Uses the shared symmetric key derived from classical Diffie-Hellman
(cipher.py) or ECDH (enhanced.py).

How it works:
    - On startup, a Diffie-Hellman (or ECDH) key exchange is simulated
      between two parties (Alice and Bob) inside the same program,
      producing a shared symmetric key.
    - Any text typed in the "Text" tab is encrypted instantly, as you type
      (on every KeyRelease event).
    - Any image added in the "Image" tab is encrypted instantly as soon as
      it's selected.
    - Uses only the Python standard library (tkinter) plus the project's
      own cipher.py / enhanced.py. No external libraries (no PIL, etc.).

Requirements:
    Place this file directly next to cipher.py and enhanced.py.

Run:
    python live_app.py
"""

import os
import sys
import tempfile
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cipher
import enhanced


# ---------------------------------------------------------------------------
# Establish the shared key (Alice/Bob simulated inside the same app, no network)
# ---------------------------------------------------------------------------
def establish_shared_key(use_ecdh: bool) -> bytes:
    module = enhanced if use_ecdh else cipher

    alice_priv = module.generate_private_key()
    bob_priv = module.generate_private_key()

    alice_pub = module.compute_public_key(alice_priv)
    bob_pub = module.compute_public_key(bob_priv)

    key_alice = module.compute_shared_secret(bob_pub, alice_priv)
    key_bob = module.compute_shared_secret(alice_pub, bob_priv)

    assert key_alice == key_bob, "Key exchange failed!"
    return key_alice


# ---------------------------------------------------------------------------
# Convert arbitrary bytes into a PPM image (to visually preview the
# encrypted output as noise) — no external library needed, since PPM is a
# format tkinter.PhotoImage understands natively.
# ---------------------------------------------------------------------------
def bytes_to_ppm_file(data: bytes, path: str) -> None:
    n = len(data)
    pixel_count = max(1, n // 3)
    width = max(1, int(pixel_count ** 0.5))
    height = max(1, -(-pixel_count // width))  # ceil division

    needed = width * height * 3
    padded = (data + b"\x00" * needed)[:needed]

    header = f"P6\n{width} {height}\n255\n".encode("ascii")
    with open(path, "wb") as f:
        f.write(header)
        f.write(padded)


TMP_ENC_IMG = os.path.join(tempfile.gettempdir(), "dh_live_encrypted_preview.ppm")


class LiveApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Diffie-Hellman / ECDH — Live Encryption")
        self.root.geometry("900x650")

        self.shared_key: bytes | None = None
        self.image_bytes: bytes | None = None
        self.image_path: str | None = None
        self.image_ext: str | None = None
        self.enc_bytes: bytes | None = None
        self.dec_bytes: bytes | None = None

        self._orig_img_ref = None
        self._enc_img_ref = None
        self._dec_img_ref = None

        self._build_key_panel()
        self._build_notebook()
        self._refresh_key(initial=True)

    # ------------------------------------------------------------------
    # Top bar: algorithm choice + key regeneration
    # ------------------------------------------------------------------
    def _build_key_panel(self):
        frame = ttk.Frame(self.root, padding=10)
        frame.pack(fill="x")

        ttk.Label(frame, text="Key exchange type:").pack(side="left")

        self.algo_var = tk.StringVar(value="dh")
        ttk.Radiobutton(
            frame, text="Classical DH (2048-bit)",
            variable=self.algo_var, value="dh", command=self._refresh_key,
        ).pack(side="left", padx=5)
        ttk.Radiobutton(
            frame, text="ECDH (secp256k1)",
            variable=self.algo_var, value="ecdh", command=self._refresh_key,
        ).pack(side="left", padx=5)

        ttk.Button(
            frame, text="🔄 Generate new key", command=self._refresh_key
        ).pack(side="left", padx=15)

        self.key_label = ttk.Label(frame, text="", foreground="#0a7d1f")
        self.key_label.pack(side="left", padx=10)

    def _refresh_key(self, initial: bool = False):
        use_ecdh = self.algo_var.get() == "ecdh"
        self.shared_key = establish_shared_key(use_ecdh)
        self.key_label.config(
            text=f"✔ Shared key established ({self.shared_key.hex()[:16]}...)"
        )
        if not initial:
            self._encrypt_text_live()
            if self.image_bytes is not None:
                self._encrypt_current_image()

    # ------------------------------------------------------------------
    # Tabs
    # ------------------------------------------------------------------
    def _build_notebook(self):
        nb = ttk.Notebook(self.root)
        nb.pack(fill="both", expand=True, padx=10, pady=10)

        self.text_tab = ttk.Frame(nb)
        self.image_tab = ttk.Frame(nb)
        nb.add(self.text_tab, text="📝 Text")
        nb.add(self.image_tab, text="🖼️ Image")

        self._build_text_tab()
        self._build_image_tab()

    # ---- Text tab ----
    def _build_text_tab(self):
        frame = self.text_tab

        ttk.Label(frame, text="Type your text here (encrypted as you type):").pack(anchor="w", pady=(10, 0))
        self.plain_text = tk.Text(frame, height=6, wrap="word")
        self.plain_text.pack(fill="x", padx=5, pady=5)
        self.plain_text.bind("<KeyRelease>", lambda e: self._encrypt_text_live())

        ttk.Label(frame, text="Encrypted text (Hex):").pack(anchor="w")
        self.cipher_text = tk.Text(frame, height=6, wrap="word", state="disabled", background="#f5f5f5")
        self.cipher_text.pack(fill="x", padx=5, pady=5)

        ttk.Label(frame, text="Decrypted (verification — should match the original):").pack(anchor="w")
        self.decrypted_text = tk.Text(frame, height=6, wrap="word", state="disabled", background="#eefaf0")
        self.decrypted_text.pack(fill="x", padx=5, pady=5)

    def _encrypt_text_live(self):
        plaintext = self.plain_text.get("1.0", "end-1c").encode("utf-8")

        self._set_text_widget(self.cipher_text, "")
        self._set_text_widget(self.decrypted_text, "")

        if not plaintext or self.shared_key is None:
            return

        ct = cipher.encrypt(self.shared_key, plaintext)
        pt = cipher.decrypt(self.shared_key, ct)

        self._set_text_widget(self.cipher_text, ct.hex())
        self._set_text_widget(self.decrypted_text, pt.decode("utf-8", errors="replace"))

    @staticmethod
    def _set_text_widget(widget: tk.Text, content: str):
        widget.config(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", content)
        widget.config(state="disabled")

    # ---- Image tab ----
    def _build_image_tab(self):
        frame = self.image_tab

        top = ttk.Frame(frame)
        top.pack(fill="x", pady=10)
        ttk.Button(top, text="📂 Choose image", command=self._choose_image).pack(side="left", padx=5)
        ttk.Button(top, text="💾 Save encrypted", command=self._save_encrypted_image).pack(side="left", padx=5)
        ttk.Button(top, text="💾 Save decrypted", command=self._save_decrypted_image).pack(side="left", padx=5)

        self.image_info = ttk.Label(frame, text="No image selected yet.")
        self.image_info.pack(anchor="w", padx=5)

        previews = ttk.Frame(frame)
        previews.pack(fill="both", expand=True, pady=10)

        col1 = ttk.Frame(previews)
        col1.pack(side="left", expand=True, fill="both", padx=5)
        ttk.Label(col1, text="Original").pack()
        self.orig_canvas = tk.Label(col1, background="#ddd")
        self.orig_canvas.pack(expand=True, fill="both")

        col2 = ttk.Frame(previews)
        col2.pack(side="left", expand=True, fill="both", padx=5)
        ttk.Label(col2, text="Encrypted (looks like noise)").pack()
        self.enc_canvas = tk.Label(col2, background="#ddd")
        self.enc_canvas.pack(expand=True, fill="both")

        col3 = ttk.Frame(previews)
        col3.pack(side="left", expand=True, fill="both", padx=5)
        ttk.Label(col3, text="Decrypted (verification)").pack()
        self.dec_canvas = tk.Label(col3, background="#ddd")
        self.dec_canvas.pack(expand=True, fill="both")

    def _choose_image(self):
        path = filedialog.askopenfilename(
            title="Choose an image",
            filetypes=[("Images", "*.png *.gif *.ppm *.pgm *.jpg *.jpeg *.bmp"), ("All files", "*.*")],
        )
        if not path:
            return

        self.image_path = path
        self.image_ext = os.path.splitext(path)[1]
        with open(path, "rb") as f:
            self.image_bytes = f.read()

        self.image_info.config(
            text=f"File: {os.path.basename(path)}  |  Size: {len(self.image_bytes)} bytes"
        )

        self._show_original_preview(path)
        self._encrypt_current_image()  # instant encryption as soon as the image is added

    def _show_original_preview(self, path: str):
        try:
            img = tk.PhotoImage(file=path)
            img = self._fit(img)
            self._orig_img_ref = img
            self.orig_canvas.config(image=img, text="")
        except tk.TclError:
            self._orig_img_ref = None
            self.orig_canvas.config(
                image="",
                text="(Format not directly previewable in tkinter,\n"
                     "but encryption still works fine on the raw bytes)",
            )

    def _encrypt_current_image(self):
        if self.image_bytes is None or self.shared_key is None:
            return

        self.enc_bytes = cipher.encrypt(self.shared_key, self.image_bytes)
        self.dec_bytes = cipher.decrypt(self.shared_key, self.enc_bytes)

        ok = self.dec_bytes == self.image_bytes
        note = "✔ Verified: decrypted matches original" if ok else "✘ Verification failed!"
        self.image_info.config(
            text=f"File: {os.path.basename(self.image_path)}  |  "
                 f"Size: {len(self.image_bytes)} bytes  |  {note}"
        )

        # preview the encrypted image as visual noise
        bytes_to_ppm_file(self.enc_bytes, TMP_ENC_IMG)
        try:
            enc_img = tk.PhotoImage(file=TMP_ENC_IMG)
            enc_img = self._fit(enc_img)
            self._enc_img_ref = enc_img
            self.enc_canvas.config(image=enc_img, text="")
        except tk.TclError:
            self.enc_canvas.config(image="", text="Could not render preview")

        # preview the decrypted image (bytes are identical to the original)
        try:
            dec_img = tk.PhotoImage(file=self.image_path)
            dec_img = self._fit(dec_img)
            self._dec_img_ref = dec_img
            self.dec_canvas.config(image=dec_img, text="")
        except tk.TclError:
            self.dec_canvas.config(image="", text=note)

    @staticmethod
    def _fit(img: tk.PhotoImage, max_side: int = 260) -> tk.PhotoImage:
        w, h = img.width(), img.height()
        factor = max(1, int(max(w, h) / max_side))
        if factor > 1:
            img = img.subsample(factor, factor)
        return img

    def _save_encrypted_image(self):
        if self.enc_bytes is None:
            messagebox.showwarning("Warning", "Add an image first.")
            return
        out = filedialog.asksaveasfilename(defaultextension=".bin", initialfile="encrypted_image.bin")
        if out:
            with open(out, "wb") as f:
                f.write(self.enc_bytes)
            messagebox.showinfo("Done", f"Encrypted image saved to:\n{out}")

    def _save_decrypted_image(self):
        if self.dec_bytes is None:
            messagebox.showwarning("Warning", "Add an image first.")
            return
        ext = self.image_ext or ".bin"
        out = filedialog.asksaveasfilename(defaultextension=ext, initialfile=f"decrypted_image{ext}")
        if out:
            with open(out, "wb") as f:
                f.write(self.dec_bytes)
            messagebox.showinfo("Done", f"Decrypted image saved to:\n{out}")


if __name__ == "__main__":
    root = tk.Tk()
    app = LiveApp(root)
    root.mainloop()
