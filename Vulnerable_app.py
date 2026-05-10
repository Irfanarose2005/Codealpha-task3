# vulnerable_app.py
# CodeAlpha Internship - Task 3: Secure Coding Review
# WARNING: This file contains INTENTIONAL security vulnerabilities for educational purposes.
# DO NOT use this code in production!

import sqlite3
import hashlib
import os
import pickle
import subprocess

# ─── VULNERABILITY 1: Hardcoded credentials ───────────────────────────────────
SECRET_KEY = "admin123"
DB_PASSWORD = "root"
API_KEY = "sk-12345abcde"

# ─── VULNERABILITY 2: No input validation, SQL Injection ──────────────────────
def login(username, password):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # VULN: Direct string formatting → SQL Injection
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
    cursor.execute(query)
    result = cursor.fetchone()
    conn.close()
    return result

# ─── VULNERABILITY 3: Weak hashing (MD5) ─────────────────────────────────────
def hash_password(password):
    # VULN: MD5 is broken and should never be used for passwords
    return hashlib.md5(password.encode()).hexdigest()

# ─── VULNERABILITY 4: No authentication check, IDOR ──────────────────────────
def get_user_data(user_id):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # VULN: Any user can access any user_id (no ownership check)
    query = f"SELECT * FROM users WHERE id={user_id}"
    cursor.execute(query)
    return cursor.fetchone()

# ─── VULNERABILITY 5: Command Injection ──────────────────────────────────────
def ping_host(hostname):
    # VULN: User input directly passed to shell command
    result = os.system(f"ping -c 1 {hostname}")
    return result

# ─── VULNERABILITY 6: Insecure Deserialization ────────────────────────────────
def load_user_session(session_data):
    # VULN: Deserializing untrusted data with pickle
    return pickle.loads(session_data)

def log_login(username, password):
    # VULN: Logging plaintext passwords
    print(f"[LOG] Login attempt: username={username}, password={password}")
    with open("app.log", "a") as f:
        f.write(f"username={username} password={password}\n")

def authenticate(username, password):
    log_login(username, password)
    # VULN: No lockout after failed attempts
    hashed = hash_password(password)
    return login(username, hashed)

def read_user_file(filename):
    # VULN: User controls filename, can read /etc/passwd etc.
    with open(f"uploads/{filename}", "r") as f:
        return f.read()

def get_system_info():
    # VULN: Exposing system information to users
    info = subprocess.check_output("uname -a && whoami && cat /etc/passwd", shell=True)
    return info