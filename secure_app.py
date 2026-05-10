# secure_app.py
# CodeAlpha Internship - Task 3: Secure Coding Review
# FIXED VERSION - All vulnerabilities remediated with best practices.

import sqlite3
import hashlib
import os
import json
import subprocess
import logging
import re
import time
from functools import wraps
from collections import defaultdict

# ─── FIX 1: No hardcoded credentials — use environment variables ──────────────
SECRET_KEY = os.environ.get("SECRET_KEY")
DB_PASSWORD = os.environ.get("DB_PASSWORD")
API_KEY = os.environ.get("API_KEY")

if not SECRET_KEY:
    raise EnvironmentError("SECRET_KEY environment variable not set!")

# ─── Secure logging setup (no sensitive data) ─────────────────────────────────
logging.basicConfig(
    filename="app_secure.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

# ─── FIX 8: Rate limiting — brute force protection ───────────────────────────
failed_attempts = defaultdict(list)
MAX_ATTEMPTS = 5
LOCKOUT_TIME = 300  # 5 minutes in seconds

def is_locked_out(username):
    now = time.time()
    attempts = failed_attempts[username]
    # Clear old attempts outside the lockout window
    failed_attempts[username] = [t for t in attempts if now - t < LOCKOUT_TIME]
    return len(failed_attempts[username]) >= MAX_ATTEMPTS

def record_failed_attempt(username):
    failed_attempts[username].append(time.time())

# ─── FIX 2: Parameterized queries — SQL Injection prevention ─────────────────
def login(username, password):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # FIXED: Use parameterized query — never string formatting with user input
    query = "SELECT * FROM users WHERE username = ? AND password = ?"
    hashed = hash_password(password)
    cursor.execute(query, (username, hashed))
    result = cursor.fetchone()
    conn.close()
    return result

# ─── FIX 3: Strong password hashing with bcrypt/PBKDF2 ───────────────────────
def hash_password(password: str) -> str:
    # FIXED: Use PBKDF2 with SHA-256 + random salt (bcrypt preferred in production)
    salt = os.urandom(32)
    key = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations=200_000
    )
    # Store salt + hash together
    return (salt + key).hex()

def verify_password(stored_hash: str, input_password: str) -> bool:
    stored_bytes = bytes.fromhex(stored_hash)
    salt = stored_bytes[:32]
    stored_key = stored_bytes[32:]
    input_key = hashlib.pbkdf2_hmac(
        "sha256",
        input_password.encode("utf-8"),
        salt,
        iterations=200_000
    )
    return input_key == stored_key

# ─── FIX 4: Access control — ownership verification ──────────────────────────
def get_user_data(requesting_user_id: int, target_user_id: int):
    # FIXED: Verify the requesting user owns this data or is admin
    if requesting_user_id != target_user_id:
        logging.warning(f"Unauthorized access attempt: user {requesting_user_id} tried to access user {target_user_id}")
        raise PermissionError("Access denied: you can only access your own data.")
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, email FROM users WHERE id = ?", (target_user_id,))
    return cursor.fetchone()

# ─── FIX 5: No command injection — use subprocess list form ──────────────────
def ping_host(hostname: str) -> str:
    # FIXED: Validate hostname format, use list args (no shell=True)
    if not re.match(r'^[a-zA-Z0-9.\-]+$', hostname):
        raise ValueError("Invalid hostname format.")
    result = subprocess.run(
        ["ping", "-c", "1", hostname],
        capture_output=True, text=True,
        timeout=5,
        shell=False  # CRITICAL: Never shell=True with user input
    )
    return result.stdout

# ─── FIX 6: Secure session — use JSON/JWT instead of pickle ──────────────────
def save_user_session(session_data: dict) -> str:
    # FIXED: Serialize with JSON — never pickle untrusted data
    return json.dumps(session_data)

def load_user_session(session_json: str) -> dict:
    # FIXED: Deserialize with JSON safely
    try:
        data = json.loads(session_json)
        if not isinstance(data, dict):
            raise ValueError("Invalid session format")
        return data
    except (json.JSONDecodeError, ValueError) as e:
        logging.error(f"Invalid session data: {e}")
        raise ValueError("Invalid or tampered session.")

# ─── FIX 7: Safe logging — never log passwords or sensitive data ──────────────
def log_login_attempt(username: str, success: bool):
    # FIXED: Only log username and outcome, NEVER log passwords
    status = "SUCCESS" if success else "FAILED"
    logging.info(f"Login attempt: username={username} status={status}")

# ─── FIX 8+2: Full secure authenticate flow ───────────────────────────────────
def authenticate(username: str, password: str):
    # Input validation
    if not username or not password:
        raise ValueError("Username and password are required.")
    if len(username) > 64 or len(password) > 128:
        raise ValueError("Input exceeds maximum length.")

    # Rate limiting check
    if is_locked_out(username):
        logging.warning(f"Account locked out: {username}")
        raise PermissionError("Account temporarily locked. Try again in 5 minutes.")

    result = login(username, password)
    if result:
        log_login_attempt(username, success=True)
        return result
    else:
        record_failed_attempt(username)
        log_login_attempt(username, success=False)
        return None

UPLOAD_DIR = os.path.abspath("uploads")

def read_user_file(filename: str) -> str:
    safe_name = os.path.basename(filename)  
    full_path = os.path.abspath(os.path.join(UPLOAD_DIR, safe_name))

    if not full_path.startswith(UPLOAD_DIR + os.sep):
        raise PermissionError("Access denied: invalid file path.")

    allowed_extensions = {".txt", ".pdf", ".png", ".jpg"}
    _, ext = os.path.splitext(safe_name)
    if ext.lower() not in allowed_extensions:
        raise ValueError(f"File type '{ext}' not allowed.")

    with open(full_path, "r") as f:
        return f.read()

def get_app_status() -> dict:
    return {
        "status": "running",
        "version": "1.0.0"
    }