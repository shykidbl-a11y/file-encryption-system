# =========================
# 1. IMPORTS
# =========================
import tkinter as tk
from tkinter import filedialog, messagebox
import os
import base64
import secrets
from datetime import datetime

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes


# =========================
# 2. STORAGE SETUP (FIXED PATHS)
# =========================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

ENCRYPT_DIR = os.path.join(BASE_DIR, "encrypted_files")
DECRYPT_DIR = os.path.join(BASE_DIR, "decrypted_files")

os.makedirs(ENCRYPT_DIR, exist_ok=True)
os.makedirs(DECRYPT_DIR, exist_ok=True)

LOG_FILE = os.path.join(BASE_DIR, "activity_log.txt")


# =========================
# 3. GLOBAL VARIABLES
# =========================
encrypt_file_path = ""
decrypt_file_path = ""
password_hidden = True

failed_attempts = 0
lockout_active = False
lockout_seconds = 60


# =========================
# 4. LOGGING SYSTEM
# =========================
def log_event(event):
    with open(LOG_FILE, "a") as f:
        f.write(f"[{datetime.now()}] {event}\n")


# =========================
# 5. FILE BROWSING
# =========================
def browse_encrypt_file():
    global encrypt_file_path

    file_path = filedialog.askopenfilename()

    if file_path:
        encrypt_file_path = file_path
        file_label.config(text=f"Encrypt: {os.path.basename(file_path)}")
        status_label.config(text="File selected for encryption", fg="#90ee90")
        log_event("Selected file for encryption")


def browse_decrypt_file():
    global decrypt_file_path

    file_path = filedialog.askopenfilename(
        initialdir=ENCRYPT_DIR
    )

    if file_path:
        decrypt_file_path = file_path
        file_label.config(text=f"Decrypt: {os.path.basename(file_path)}")
        status_label.config(text="File selected for decryption", fg="#87cefa")
        log_event("Selected file for decryption")


# =========================
# 6. KEY GENERATION
# =========================
def generate_key(password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


# =========================
# 7. PASSWORD VALIDATION
# =========================
def validate_password_strength(password):

    if len(password) < 8:
        return "Password must be at least 8 characters"

    if not any(c.isupper() for c in password):
        return "Must include uppercase letter"

    if not any(c.isdigit() for c in password):
        return "Must include number"

    if not any(not c.isalnum() for c in password):
        return "Must include special character"

    return None


# =========================
# 8. LOCKOUT SYSTEM
# =========================
def start_lockout():
    global lockout_active, lockout_seconds

    lockout_active = True
    lockout_seconds = 60

    def countdown():
        global lockout_seconds, lockout_active

        if lockout_seconds > 0:
            status_label.config(
                text=f"Locked: {lockout_seconds}s",
                fg="red"
            )
            lockout_seconds -= 1
            root.after(1000, countdown)
        else:
            lockout_active = False
            status_label.config(text="Status: Ready", fg="white")

    countdown()


# =========================
# 9. PASSWORD HANDLING
# =========================
def clear_placeholder(event):
    if password_entry.get() == "Enter password":
        password_entry.delete(0, tk.END)
        password_entry.config(show="*", fg="white")


def add_placeholder(event=None):
    if password_entry.get() == "":
        password_entry.insert(0, "Enter password")
        password_entry.config(show="", fg="#94a3b8")


def toggle_password():
    global password_hidden

    if password_entry.get() == "Enter password":
        return

    password_hidden = not password_hidden

    if password_hidden:
        password_entry.config(show="*")
        eye_btn.config(text="👁")
    else:
        password_entry.config(show="")
        eye_btn.config(text="🔒")


# =========================
# 10. ENCRYPT FILE
# =========================
def encrypt_file():

    if not encrypt_file_path:
        messagebox.showerror("Error", "Select file first")
        return

    password = password_entry.get()

    if password in ["", "Enter password"]:
        messagebox.showerror("Error", "Enter password")
        return

    error = validate_password_strength(password)
    if error:
        messagebox.showerror("Weak Password", error)
        return

    try:
        salt = secrets.token_bytes(16)

        cipher = Fernet(generate_key(password, salt))

        with open(encrypt_file_path, "rb") as f:
            data = f.read()

        encrypted_data = cipher.encrypt(data)

        file_name = os.path.basename(encrypt_file_path)

        encrypted_path = os.path.join(
            ENCRYPT_DIR,
            file_name + ".encrypted"
        )

        with open(encrypted_path, "wb") as f:
            f.write(salt + encrypted_data)

        log_event("Encrypted: " + file_name)

        status_label.config(text="Encryption Successful", fg="#22c55e")

        messagebox.showinfo("Success", f"Saved:\n{os.path.abspath(encrypted_path)}")

    except Exception as e:
        messagebox.showerror("Error", str(e))


# =========================
# 11. DECRYPT FILE
# =========================
def decrypt_file():
    global failed_attempts

    if lockout_active:
        messagebox.showwarning("Locked", "Try again later")
        return

    if not decrypt_file_path:
        messagebox.showerror("Error", "Select file first")
        return

    password = password_entry.get()

    if password in ["", "Enter password"]:
        messagebox.showerror("Error", "Enter password")
        return

    try:
        with open(decrypt_file_path, "rb") as f:
            data = f.read()

        salt = data[:16]
        encrypted_data = data[16:]

        cipher = Fernet(generate_key(password, salt))
        decrypted_data = cipher.decrypt(encrypted_data)

        file_name = os.path.basename(decrypt_file_path).replace(".encrypted", "")

        decrypted_path = os.path.join(
            DECRYPT_DIR,
            "decrypted_" + file_name
        )

        with open(decrypted_path, "wb") as f:
            f.write(decrypted_data)

        failed_attempts = 0

        log_event("Decrypted: " + file_name)

        status_label.config(text="Decryption Successful", fg="#22c55e")

        messagebox.showinfo("Success", f"Saved:\n{os.path.abspath(decrypted_path)}")

    except Exception:
        failed_attempts += 1
        if failed_attempts >= 3:
            start_lockout()
            failed_attempts = 0
        else:
            messagebox.showerror("Error", f"Wrong password ({failed_attempts}/3)")


# =========================
# 12. VIEW LOGS
# =========================
def view_logs():
    log_window = tk.Toplevel(root)
    log_window.title("Activity Logs")
    log_window.geometry("500x400")

    text = tk.Text(log_window, bg="#1e293b", fg="white")
    text.pack(fill="both", expand=True)

    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, "r") as f:
            text.insert("1.0", f.read())
    else:
        text.insert("1.0", "No logs found.")


# =========================
# 13. GUI (FULL RESTORED)
# =========================
root = tk.Tk()
root.title("Secure File Encryption System")
root.geometry("650x480")
root.configure(bg="#0b1220")
root.resizable(False, False)

tk.Label(
    root,
    text="SECURE FILE ENCRYPTION SYSTEM",
    fg="white",
    bg="#0b1220",
    font=("Arial", 16, "bold")
).pack(pady=10)

file_label = tk.Label(root, text="No file selected", fg="#cbd5e1", bg="#0b1220")
file_label.pack(pady=10)

# Password
password_frame = tk.Frame(root, bg="#0b1220")
password_frame.pack(pady=10)

password_entry = tk.Entry(
    password_frame,
    width=32,
    fg="#94a3b8",
    bg="#1e293b",
    insertbackground="white"
)

password_entry.insert(0, "Enter password")
password_entry.bind("<FocusIn>", clear_placeholder)
password_entry.bind("<FocusOut>", add_placeholder)
password_entry.pack(side="left", ipady=5)

eye_btn = tk.Button(
    password_frame,
    text="👁",
    bg="#1e293b",
    fg="white",
    command=toggle_password
)
eye_btn.pack(side="left", padx=5)

btn_style = {
    "width": 25,
    "bg": "#1e293b",
    "fg": "white",
    "activebackground": "#334155",
    "cursor": "hand2",
    "relief": "flat"
}

tk.Button(root, text="Browse Encrypt File", command=browse_encrypt_file, **btn_style).pack(pady=4)
tk.Button(root, text="Encrypt File", command=encrypt_file, **btn_style).pack(pady=4)
tk.Button(root, text="Browse Decrypt File", command=browse_decrypt_file, **btn_style).pack(pady=4)
tk.Button(root, text="Decrypt File", command=decrypt_file, **btn_style).pack(pady=4)
tk.Button(root, text="View Activity Logs", command=view_logs, **btn_style).pack(pady=4)

status_label = tk.Label(root, text="Status: Ready", fg="#94a3b8", bg="#0b1220")
status_label.pack(pady=10)

tk.Button(root, text="Exit", command=root.destroy, bg="#ef4444", fg="white").pack(pady=10)

root.mainloop()