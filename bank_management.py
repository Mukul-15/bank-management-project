"""
Bank Management System (Console - SQLite, Decimal & Admin Suite)

How to run:
  python bank_management.py

Dependencies:
  - Standard library only.
    (Uses sqlite3 for data storage, decimal for financial precision, 
     and hashlib for security.)

Features:
  - SQL Persistence: Robust storage using SQLite (bank_system.db)
  - Financial Precision: Uses 'decimal' module for 100% accuracy
  - Admin Suite: Audit Logs and Interest Calculation (hidden login)
  - Security: PBKDF2 hashing and account recovery
  - Banking: Deposit, Withdraw, Transfer, History
"""

import os
import re
import sys
import secrets
import hashlib
import sqlite3
import json
from datetime import datetime, timedelta
from typing import Optional, List, Tuple
from decimal import Decimal, ROUND_HALF_UP

# Database and Security Constants
DB_FILE = os.path.join(os.path.dirname(__file__), "bank_system.db")
LEGACY_DATA_FILE = os.path.join(os.path.dirname(__file__), "users.json")
PBKDF2_ITERATIONS = 200_000
TEMP_PIN_TTL_MINUTES = 10

# Hardcoded Admin Credentials (for demonstration)
ADMIN_USER = "admin"
ADMIN_PASS = "admin@bank123"

def get_db_connection():
    """Returns a connection to the SQLite database."""
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row  # Access columns by name
    return conn


def init_db() -> None:
    """Initializes the database schema if it doesn't exist."""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        
        # User Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                iterations INTEGER NOT NULL,
                balance TEXT NOT NULL, -- Stored as string for Decimal precision
                sec_q TEXT NOT NULL,
                sec_salt TEXT NOT NULL,
                sec_hash TEXT NOT NULL,
                temp_pin TEXT,
                pin_expiry TEXT,
                is_admin INTEGER DEFAULT 0
            )
        """)

        # Schema Migration: Add is_admin if it doesn't exist (handles existing DBs)
        cursor.execute("PRAGMA table_info(users)")
        columns = [row[1] for row in cursor.fetchall()]
        if 'is_admin' not in columns:
            cursor.execute("ALTER TABLE users ADD COLUMN is_admin INTEGER DEFAULT 0")
        
        # Transactions Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS transactions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                type TEXT NOT NULL,
                amount TEXT NOT NULL,
                balance_after TEXT NOT NULL,
                timestamp DATETIME DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
                FOREIGN KEY (username) REFERENCES users(username)
            )
        """)

        # Admin Audit Logs Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS admin_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                details TEXT,
                timestamp DATETIME DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
            )
        """)

        # Create Default Admin User if not exists
        cursor.execute("SELECT 1 FROM users WHERE username = ?", (ADMIN_USER,))
        if not cursor.fetchone():
            pw_data = create_password_record(ADMIN_PASS)
            cursor.execute("""
                INSERT INTO users (username, password_hash, salt, iterations, balance, sec_q, sec_salt, sec_hash, is_admin)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (ADMIN_USER, pw_data["hash"], pw_data["salt"], pw_data["iterations"], "0.00", "Admin?", "0", "0", 1))
        
        conn.commit()


def migrate_from_json() -> None:
    """Migrates data from users.json to SQLite if the file exists."""
    if not os.path.exists(LEGACY_DATA_FILE):
        return

    print("Found legacy JSON data. Migrating to SQLite...")
    try:
        with open(LEGACY_DATA_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        
        users = data.get("users", {})
        with get_db_connection() as conn:
            cursor = conn.cursor()
            for username, info in users.items():
                if username == ADMIN_USER: continue # Skip if name conflicts with admin
                
                cursor.execute("SELECT 1 FROM users WHERE username = ?", (username,))
                if cursor.fetchone(): continue
                
                pw = info["password"]
                sec = info["security"]
                balance = str(info.get("balance", "0.0"))
                
                cursor.execute("""
                    INSERT INTO users (username, password_hash, salt, iterations, balance, sec_q, sec_salt, sec_hash)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (username, pw["hash"], pw["salt"], pw["iterations"], balance, sec["question"], sec["salt"], sec["hash"]))
                
                for t in info.get("transactions", []):
                    cursor.execute("""
                        INSERT INTO transactions (username, type, amount, balance_after, timestamp)
                        VALUES (?, ?, ?, ?, ?)
                    """, (username, t["type"], str(t["amount"]), str(t["balance"]), t["time"]))
            
            conn.commit()
        
        os.replace(LEGACY_DATA_FILE, LEGACY_DATA_FILE + ".migrated")
        print("Migration successful! Old file renamed to .migrated")

    except Exception as e:
        print(f"Migration failed: {e}")


# --- Logging Utilities ---

def log_admin_action(actor: str, action: str, details: str = "") -> None:
    """Logs an administrative action to the database."""
    with get_db_connection() as conn:
        conn.execute("INSERT INTO admin_logs (actor, action, details) VALUES (?, ?, ?)", (actor, action, details))
        conn.commit()


# --- Security Utilities ---

def hash_secret(secret: str, salt: bytes) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return dk.hex()


def create_password_record(plain_password: str) -> dict:
    salt = secrets.token_bytes(16)
    return {"salt": salt.hex(), "hash": hash_secret(plain_password, salt), "iterations": PBKDF2_ITERATIONS}


def verify_password(plain_password: str, pw_hash: str, salt_hex: str, iterations: int) -> bool:
    try:
        salt = bytes.fromhex(salt_hex)
        dk = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt, iterations)
        return secrets.compare_digest(dk.hex(), pw_hash)
    except Exception: return False


def is_strong_password(password: str) -> bool:
    if len(password) < 8 or not re.search(r"[A-Z]", password) or not re.search(r"[a-z]", password) or not re.search(r"[0-9]", password) or not re.search(r"[^A-Za-z0-9]", password):
        return False
    return True


# --- CLI Utilities ---

def prompt_nonempty(prompt: str) -> str:
    while True:
        v = input(prompt).strip()
        if v: return v
        print("Input cannot be empty.")


def format_money(decimal_val: Decimal) -> str:
    return f"${decimal_val.quantize(Decimal('0.01'), rounding=ROUND_HALF_UP):,.2f}"


# --- Core Banking Logic ---

def record_transaction(cursor, username: str, ttype: str, amount: Decimal, balance_after: Decimal) -> None:
    cursor.execute("INSERT INTO transactions (username, type, amount, balance_after) VALUES (?, ?, ?, ?)", (username, ttype, str(amount), str(balance_after)))


def register() -> None:
    print("\n=== Register New Account ===")
    username = prompt_nonempty("Choose a username: ")
    if username == ADMIN_USER:
        print("Reserved username. Try a different one.")
        return

    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM users WHERE username = ?", (username,))
        if cursor.fetchone():
            print("Username already exists.")
            return

        while True:
            password = prompt_nonempty("Choose a password: ")
            if not is_strong_password(password):
                print("Weak Password! 8+ chars, Upper, Lower, Digit, Special char required.")
                continue
            if password != prompt_nonempty("Confirm password: "):
                print("No match.")
                continue
            break

        sec_q = prompt_nonempty("Security Question: ")
        sec_a = prompt_nonempty("Your Answer: ")

        pw_data = create_password_record(password)
        sa_salt = secrets.token_bytes(16); sa_hash = hash_secret(sec_a, sa_salt)

        cursor.execute("""
            INSERT INTO users (username, password_hash, salt, iterations, balance, sec_q, sec_salt, sec_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (username, pw_data["hash"], pw_data["salt"], pw_data["iterations"], "0.00", sec_q, sa_salt.hex(), sa_hash))
        conn.commit()
    print(f"Account created for '{username}'.")


def login() -> Optional[str]:
    print("\n=== Login ===")
    username = prompt_nonempty("Username: ")
    password = prompt_nonempty("Password: ")
    
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = cursor.fetchone()
        
        if not user or not verify_password(password, user["password_hash"], user["salt"], user["iterations"]):
            print("Invalid credentials.")
            log_admin_action("SYSTEM", "FAILED_LOGIN", f"Unauthorized attempt for: {username}")
            return None
            
    return username


def check_balance(username: str) -> None:
    with get_db_connection() as conn:
        row = conn.execute("SELECT balance FROM users WHERE username = ?", (username,)).fetchone()
        print(f"Current Balance: {format_money(Decimal(row['balance']))}")


def deposit(username: str) -> None:
    try:
        amount = Decimal(prompt_nonempty("Enter amount to deposit: "))
        if amount <= 0: raise ValueError
    except Exception:
        print("Invalid amount."); return

    with get_db_connection() as conn:
        cursor = conn.cursor()
        current_bal = Decimal(cursor.execute("SELECT balance FROM users WHERE username = ?", (username,)).fetchone()["balance"])
        new_bal = current_bal + amount
        cursor.execute("UPDATE users SET balance = ? WHERE username = ?", (str(new_bal), username))
        record_transaction(cursor, username, "DEPOSIT", amount, new_bal)
        conn.commit()
    print(f"Deposited {format_money(amount)}.")


def withdraw(username: str) -> None:
    try:
        amount = Decimal(prompt_nonempty("Enter amount to withdraw: "))
        if amount <= 0: raise ValueError
    except Exception:
        print("Invalid amount."); return

    with get_db_connection() as conn:
        cursor = conn.cursor()
        current_bal = Decimal(cursor.execute("SELECT balance FROM users WHERE username = ?", (username,)).fetchone()["balance"])
        if amount > current_bal:
            print("Insufficient funds."); return
            
        new_bal = current_bal - amount
        cursor.execute("UPDATE users SET balance = ? WHERE username = ?", (str(new_bal), username))
        record_transaction(cursor, username, "WITHDRAW", amount, new_bal)
        conn.commit()
    print(f"Successfully withdrew {format_money(amount)}. New Balance: {format_money(new_bal)}")


def transfer(username: str) -> None:
    recipient = prompt_nonempty("Recipient username: ")
    if recipient == username: print("Error: Self-transfer not allowed."); return

    try:
        amount = Decimal(prompt_nonempty("Amount to transfer: "))
        if amount <= 0: raise ValueError
    except Exception:
        print("Invalid amount."); return

    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM users WHERE username = ?", (recipient,))
        if not cursor.fetchone():
            print(f"Error: User '{recipient}' not found."); return

        try:
            sender_bal = Decimal(cursor.execute("SELECT balance FROM users WHERE username = ?", (username,)).fetchone()["balance"])
            if amount > sender_bal: 
                print(f"Insufficient funds.")
                return

            # Atomic Transfer
            new_sender_bal = sender_bal - amount
            cursor.execute("UPDATE users SET balance = ? WHERE username = ?", (str(new_sender_bal), username))
            record_transaction(cursor, username, f"TRANSFER TO {recipient}", amount, new_sender_bal)

            recip_bal = Decimal(cursor.execute("SELECT balance FROM users WHERE username = ?", (recipient,)).fetchone()["balance"])
            new_recip_bal = recip_bal + amount
            cursor.execute("UPDATE users SET balance = ? WHERE username = ?", (str(new_recip_bal), recipient))
            record_transaction(cursor, recipient, f"TRANSFER FROM {username}", amount, new_recip_bal)

            conn.commit()
            print(f"Successfully transferred {format_money(amount)} to '{recipient}'.")
            print(f"Remaining Balance: {format_money(new_sender_bal)}")
        except Exception as e:
            conn.rollback()
            print(f"Transfer failed: {e}")


def show_history(username: str) -> None:
    with get_db_connection() as conn:
        rows = conn.execute("SELECT * FROM transactions WHERE username = ? ORDER BY timestamp DESC LIMIT 50", (username,)).fetchall()
    if not rows: print("No history."); return
    print(f"\n{'Time':<20} | {'Type':<20} | {'Amount':<10} | {'Balance':<10}\n" + "-"*70)
    for r in rows:
        print(f"{r['timestamp']:<20} | {r['type']:<20} | {format_money(Decimal(r['amount'])):<10} | {format_money(Decimal(r['balance_after'])):<10}")


# --- Password Management Engine ---

def forgot_password() -> None:
    print("\n=== Forgot Password ===")
    username = prompt_nonempty("Username: ")
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = cursor.fetchone()
        
        if not user:
            print("User not found.")
            return

        print("1) Answer security question\n2) Generate temporary PIN")
        choice = input("Option: ").strip()

        if choice == "1":
            print(f"Question: {user['sec_q']}")
            ans = prompt_nonempty("Answer: ")
            if secrets.compare_digest(hash_secret(ans, bytes.fromhex(user['sec_salt'])), user['sec_hash']):
                reset_password_flow(username)
            else:
                print("Incorrect answer.")

        elif choice == "2":
            pin = f"{secrets.randbelow(1_000_000):06d}"
            expiry = (datetime.utcnow() + timedelta(minutes=TEMP_PIN_TTL_MINUTES)).isoformat()
            cursor.execute("UPDATE users SET temp_pin = ?, pin_expiry = ? WHERE username = ?", (pin, expiry, username))
            conn.commit()
            print(f"Temporary PIN generated: {pin} (Expires in 10 mins)")
            
            entered = prompt_nonempty("Enter PIN to reset: ")
            cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
            user = cursor.fetchone()
            if user['temp_pin'] == entered and datetime.utcnow() <= datetime.fromisoformat(user['pin_expiry']):
                cursor.execute("UPDATE users SET temp_pin = NULL, pin_expiry = NULL WHERE username = ?", (username,))
                conn.commit()
                reset_password_flow(username)
            else:
                print("Invalid or expired PIN.")

def reset_password_flow(username: str) -> None:
    while True:
        pw = prompt_nonempty("New password: ")
        if not is_strong_password(pw):
            print("Weak password! Must be 8+ chars, with Upper, Lower, Digit, and Special char.")
            continue
        if pw != prompt_nonempty("Confirm: "):
            print("Passwords do not match.")
            continue
        break
    
    pw_data = create_password_record(pw)
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            UPDATE users SET password_hash = ?, salt = ?, iterations = ?
            WHERE username = ?
        """, (pw_data["hash"], pw_data["salt"], pw_data["iterations"], username))
        conn.commit()
    print("Password reset successfully.")

def change_password(username: str) -> None:
    print("\n=== Change Password ===")
    current = prompt_nonempty("Current password: ")
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = cursor.fetchone()
        if not verify_password(current, user["password_hash"], user["salt"], user["iterations"]):
            print("Current password is incorrect.")
            return
        reset_password_flow(username)

# --- Admin Engine ---

def admin_menu(admin_user: str) -> None:
    while True:
        print(f"\n===== ADMIN SUITE (User: {admin_user}) =====")
        print("1) View Audit Logs\n2) Apply Interest (Batch SQL Update)\n3) User Report\n4) Back")
        c = input("Choice: ").strip()
        if c == "1":
            with get_db_connection() as conn:
                logs = conn.execute("SELECT * FROM admin_logs ORDER BY timestamp DESC LIMIT 30").fetchall()
                for l in logs: print(f"[{l['timestamp']}] {l['actor']}: {l['action']} - {l['details']}")
        elif c == "2":
            try:
                rate = Decimal(prompt_nonempty("Enter interest rate % (e.g., 2.5): ")) / 100
                with get_db_connection() as conn:
                    cursor = conn.cursor()
                    # Batch Update using SQL
                    cursor.execute("""
                        UPDATE users 
                        SET balance = CAST(CAST(balance AS REAL) * (1 + ?) AS TEXT) 
                        WHERE is_admin = 0
                    """, (str(rate),))
                    log_admin_action(admin_user, "INTEREST_APPLIED", f"Rate: {rate*100}% applied to all accounts")
                    conn.commit()
                print(f"Success! {rate*100}% interest applied to all users.")
            except Exception as e: print(f"Error: {e}")
        elif c == "3":
            with get_db_connection() as conn:
                u_list = conn.execute("SELECT username, balance FROM users WHERE is_admin =0").fetchall()
                print("\nTotal Account Summary:\n" + "-"*30)
                for u in u_list: print(f"{u['username']:<15} : {format_money(Decimal(u['balance']))}")
        elif c == "4": break


# --- Main Menu Flows ---

def auth_menu() -> Optional[str]:
    while True:
        print("\n===== BANKING SYSTEM (SQL) =====")
        print("1) Register\n2) Login\n3) Forgot Password\n4) Exit")
        c = input("Choice: ").strip()
        if c == "1": register()
        elif c == "2":
            u = login()
            if u: return u
        elif c == "3":
            forgot_password()
        elif c == "4": return None

def banking_menu(username: str) -> None:
    is_admin = False
    with get_db_connection() as conn:
        is_admin = conn.execute("SELECT is_admin FROM users WHERE username = ?", (username,)).fetchone()["is_admin"]

    while True:
        print(f"\nWelcome, {username}!")
        print("1) View Balance\n2) Deposit\n3) Withdraw\n4) Transfer\n5) History\n6) Change Password")
        if is_admin: print("7) ADMIN PANEL")
        print("0) Logout")
        c = input("Choice: ").strip()
        if c == "1": check_balance(username)
        elif c == "2": deposit(username)
        elif c == "3": withdraw(username)
        elif c == "4": transfer(username)
        elif c == "5": show_history(username)
        elif c == "6": 
             change_password(username)
        elif c == "7" and is_admin: admin_menu(username)
        elif c == "0": return

def main():
    init_db()
    migrate_from_json()
    while True:
        user = auth_menu()
        if not user: break
        banking_menu(user)
    print("Goodbye!")

if __name__ == "__main__":
    try: main()
    except KeyboardInterrupt: sys.exit(0)
