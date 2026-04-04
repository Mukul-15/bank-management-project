"""
Bank Management System (Console - SQLite & Decimal Edition)

How to run:
  python bank_management.py

Dependencies:
  - Standard library only.
    (Uses sqlite3 for data storage, decimal for financial precision, 
     and hashlib for security.)

Features:
  - SQL Persistence: Robust storage using SQLite (bank_system.db)
  - Financial Precision: Uses 'decimal' module to avoid float errors
  - Security: PBKDF2 password hashing and temporary PIN recovery
  - Banking: Deposit, Withdraw, Transfer, Balance, Transaction History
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
                pin_expiry TEXT
            )
        """)
        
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
                # Skip if user already exists
                cursor.execute("SELECT 1 FROM users WHERE username = ?", (username,))
                if cursor.fetchone():
                    continue
                
                # Extract data
                pw = info["password"]
                sec = info["security"]
                balance = str(info.get("balance", "0.0"))
                
                # Insert User
                cursor.execute("""
                    INSERT INTO users (
                        username, password_hash, salt, iterations, balance, 
                        sec_q, sec_salt, sec_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    username, pw["hash"], pw["salt"], pw["iterations"], balance,
                    sec["question"], sec["salt"], sec["hash"]
                ))
                
                # Insert Transactions
                for t in info.get("transactions", []):
                    cursor.execute("""
                        INSERT INTO transactions (username, type, amount, balance_after, timestamp)
                        VALUES (?, ?, ?, ?, ?)
                    """, (username, t["type"], str(t["amount"]), str(t["balance"]), t["time"]))
            
            conn.commit()
        
        # Rename or delete legacy file
        backup_path = LEGACY_DATA_FILE + ".migrated"
        os.replace(LEGACY_DATA_FILE, backup_path)
        print(f"Migration successful! Legacy file renamed to {os.path.basename(backup_path)}")

    except Exception as e:
        print(f"Migration failed: {e}")


# --- Security Utilities ---

def hash_secret(secret: str, salt: bytes) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return dk.hex()


def create_password_record(plain_password: str) -> dict:
    salt = secrets.token_bytes(16)
    return {
        "salt": salt.hex(),
        "hash": hash_secret(plain_password, salt),
        "iterations": PBKDF2_ITERATIONS,
    }


def verify_password(plain_password: str, pw_hash: str, salt_hex: str, iterations: int) -> bool:
    try:
        salt = bytes.fromhex(salt_hex)
        dk = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt, iterations)
        return secrets.compare_digest(dk.hex(), pw_hash)
    except Exception:
        return False


def is_strong_password(password: str) -> bool:
    """Checks password complexity requirements."""
    if len(password) < 8: return False
    if not re.search(r"[A-Z]", password): return False
    if not re.search(r"[a-z]", password): return False
    if not re.search(r"[0-9]", password): return False
    if not re.search(r"[^A-Za-z0-9]", password): return False
    return True


# --- CLI Utilities ---

def prompt_nonempty(prompt: str) -> str:
    while True:
        value = input(prompt).strip()
        if value:
            return value
        print("Input cannot be empty. Please try again.")


def format_money(decimal_val: Decimal) -> str:
    """Formats a Decimal as a currency string."""
    return f"${decimal_val.quantize(Decimal('0.01'), rounding=ROUND_HALF_UP):,.2f}"


# --- Core Banking Logic ---

def record_transaction(cursor, username: str, ttype: str, amount: Decimal, balance_after: Decimal) -> None:
    cursor.execute("""
        INSERT INTO transactions (username, type, amount, balance_after)
        VALUES (?, ?, ?, ?)
    """, (username, ttype, str(amount), str(balance_after)))


def register() -> None:
    print("\n=== Register New Account ===")
    username = prompt_nonempty("Choose a username: ")
    
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM users WHERE username = ?", (username,))
        if cursor.fetchone():
            print("Username already exists. Try a different one.")
            return

        # Password registration
        while True:
            password = prompt_nonempty("Choose a password: ")
            if not is_strong_password(password):
                print("Weak Password! Must be 8+ chars, with Upper, Lower, Digit, and Special char.")
                continue
            confirm = prompt_nonempty("Confirm password: ")
            if password != confirm:
                print("Passwords do not match.")
                continue
            break

        print("Set a security question for password recovery:")
        sec_q = prompt_nonempty("Security Question: ")
        sec_a = prompt_nonempty("Your Answer: ")

        pw_data = create_password_record(password)
        sa_salt = secrets.token_bytes(16)
        sa_hash = hash_secret(sec_a, sa_salt)

        cursor.execute("""
            INSERT INTO users (
                username, password_hash, salt, iterations, balance, 
                sec_q, sec_salt, sec_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            username, pw_data["hash"], pw_data["salt"], pw_data["iterations"], "0.00",
            sec_q, sa_salt.hex(), sa_hash
        ))
        conn.commit()
    print(f"Account created for '{username}'. You can now login.")


def login() -> Optional[str]:
    print("\n=== Login ===")
    username = prompt_nonempty("Username: ")
    password = prompt_nonempty("Password: ")
    
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = cursor.fetchone()
        
        if not user or not verify_password(password, user["password_hash"], user["salt"], user["iterations"]):
            print("Invalid username or password.")
            return None
            
    print(f"Welcome back, {username}!")
    return username


def check_balance(username: str) -> None:
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT balance FROM users WHERE username = ?", (username,))
        row = cursor.fetchone()
        balance = Decimal(row["balance"])
        print(f"Current Balance: {format_money(balance)}")


def deposit(username: str) -> None:
    try:
        amount_str = prompt_nonempty("Enter amount to deposit: ")
        amount = Decimal(amount_str)
        if amount <= 0: raise ValueError
    except Exception:
        print("Invalid amount. Must be a positive number.")
        return

    with get_db_connection() as conn:
        cursor = conn.cursor()
        # Atomic Update
        cursor.execute("SELECT balance FROM users WHERE username = ?", (username,))
        current_bal = Decimal(cursor.fetchone()["balance"])
        new_bal = current_bal + amount
        
        cursor.execute("UPDATE users SET balance = ? WHERE username = ?", (str(new_bal), username))
        record_transaction(cursor, username, "DEPOSIT", amount, new_bal)
        conn.commit()
        
    print(f"Successfully deposited {format_money(amount)}. New balance: {format_money(new_bal)}")


def withdraw(username: str) -> None:
    try:
        amount_str = prompt_nonempty("Enter amount to withdraw: ")
        amount = Decimal(amount_str)
        if amount <= 0: raise ValueError
    except Exception:
        print("Invalid amount.")
        return

    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT balance FROM users WHERE username = ?", (username,))
        current_bal = Decimal(cursor.fetchone()["balance"])
        
        if amount > current_bal:
            print("Insufficient funds.")
            return
            
        new_bal = current_bal - amount
        cursor.execute("UPDATE users SET balance = ? WHERE username = ?", (str(new_bal), username))
        record_transaction(cursor, username, "WITHDRAW", amount, new_bal)
        conn.commit()
        
    print(f"Successfully withdrew {format_money(amount)}. New balance: {format_money(new_bal)}")


def transfer(username: str) -> None:
    """Demonstrates SQL Transactions: Transfer between users."""
    print("\n--- Transfer Money ---")
    recipient = prompt_nonempty("Recipient username: ")
    if recipient == username:
        print("You cannot transfer to yourself.")
        return

    try:
        amount_str = prompt_nonempty("Amount to transfer: ")
        amount = Decimal(amount_str)
        if amount <= 0: raise ValueError
    except Exception:
        print("Invalid amount.")
        return

    with get_db_connection() as conn:
        cursor = conn.cursor()
        
        # Verify Recipient
        cursor.execute("SELECT 1 FROM users WHERE username = ?", (recipient,))
        if not cursor.fetchone():
            print(f"Error: User '{recipient}' not found.")
            return

        # Start Transaction (Atomic block)
        try:
            # Check sender balance
            cursor.execute("SELECT balance FROM users WHERE username = ?", (username,))
            sender_bal = Decimal(cursor.fetchone()["balance"])
            if amount > sender_bal:
                print("Insufficient funds.")
                return

            # Debit Sender
            new_sender_bal = sender_bal - amount
            cursor.execute("UPDATE users SET balance = ? WHERE username = ?", (str(new_sender_bal), username))
            record_transaction(cursor, username, f"TRANSFER TO {recipient}", amount, new_sender_bal)

            # Credit Recipient
            cursor.execute("SELECT balance FROM users WHERE username = ?", (recipient,))
            recip_bal = Decimal(cursor.fetchone()["balance"])
            new_recip_bal = recip_bal + amount
            cursor.execute("UPDATE users SET balance = ? WHERE username = ?", (str(new_recip_bal), recipient))
            record_transaction(cursor, recipient, f"TRANSFER FROM {username}", amount, new_recip_bal)

            conn.commit()
            print(f"Successfully transferred {format_money(amount)} to '{recipient}'.")
        except Exception as e:
            conn.rollback()
            print(f"Transfer failed and was rolled back: {e}")


def show_history(username: str) -> None:
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT * FROM transactions WHERE username = ? 
            ORDER BY timestamp DESC LIMIT 50
        """, (username,))
        rows = cursor.fetchall()
        
    if not rows:
        print("No transactions found.")
        return

    print("\n--- Transaction History (latest first) ---")
    print(f"{'Time':<20} | {'Type':<20} | {'Amount':<10} | {'Balance':<10}")
    print("-" * 70)
    for row in rows:
        amount = Decimal(row["amount"])
        bal = Decimal(row["balance_after"])
        print(f"{row['timestamp']:<20} | {row['type']:<20} | {format_money(amount):<10} | {format_money(bal):<10}")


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
                # Clear PIN and allow reset
                cursor.execute("UPDATE users SET temp_pin = NULL, pin_expiry = NULL WHERE username = ?", (username,))
                conn.commit()
                reset_password_flow(username)
            else:
                print("Invalid or expired PIN.")


def reset_password_flow(username: str) -> None:
    while True:
        pw = prompt_nonempty("New password: ")
        if not is_strong_password(pw):
            print("Weak password.")
            continue
        if pw != prompt_nonempty("Confirm: "):
            print("No match.")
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
    current = prompt_nonempty("Current password: ")
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = cursor.fetchone()
        if not verify_password(current, user["password_hash"], user["salt"], user["iterations"]):
            print("Incorrect password.")
            return
        
        reset_password_flow(username)


# --- Menus ---

def auth_menu() -> Optional[str]:
    while True:
        print("\n===== BANKING SYSTEM (SQL) =====")
        print("1) Register")
        print("2) Login")
        print("3) Forgot Password")
        print("4) Exit")
        c = input("Choice: ").strip()
        if c == "1": register()
        elif c == "2":
            u = login()
            if u: return u
        elif c == "3": forgot_password()
        elif c == "4": return None
        else: print("Invalid option.")


def banking_menu(username: str) -> None:
    while True:
        print(f"\nWelcome, {username}")
        print("1) View Balance\n2) Deposit\n3) Withdraw\n4) Transfer\n5) History\n6) Settings\n7) Logout")
        c = input("Choice: ").strip()
        if c == "1": check_balance(username)
        elif c == "2": deposit(username)
        elif c == "3": withdraw(username)
        elif c == "4": transfer(username)
        elif c == "5": show_history(username)
        elif c == "6":
            print("1) Change Password\n2) Back")
            if input("> ") == "1": change_password(username)
        elif c == "7": return
        else: print("Invalid.")


def main():
    init_db()
    migrate_from_json()
    while True:
        user = auth_menu()
        if not user: break
        banking_menu(user)
    print("Goodbye!")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nLogout successful. Goodbye!")
        sys.exit(0)
