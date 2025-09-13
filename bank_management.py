"""
Bank Management System (Console)

How to run:
  python bank_management.py

Dependencies:
  - Standard library only. No external installs required.
    (Uses hashlib.pbkdf2_hmac for password hashing.)

Features:
  - User Authentication: Register, Login, Forgot Password, Change Password
  - Strong password enforcement:
      * at least 8 characters
      * at least one uppercase, one lowercase, one digit, one special character
      * if weak: prints "Weak Password, try again!"
  - Banking: Check Balance, Deposit, Withdraw (with balance check), Transaction History
  - Data Storage: JSON file with per-user salted password hash and transaction log
  - Menu-driven console UI with input validation
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
import secrets
from datetime import datetime, timedelta
from typing import Dict, Any, Optional, List
import hashlib


DATA_FILE = os.path.join(os.path.dirname(__file__), "users.json")
PBKDF2_ITERATIONS = 200_000
TEMP_PIN_TTL_MINUTES = 10
MAX_TRANSACTIONS_TO_KEEP = 50


def load_db() -> Dict[str, Any]:
    if not os.path.exists(DATA_FILE):
        return {"users": {}}
    try:
        with open(DATA_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except json.JSONDecodeError:
        # Corrupt file fallback
        return {"users": {}}


def save_db(db: Dict[str, Any]) -> None:
    tmp_path = DATA_FILE + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(db, f, indent=2)
    os.replace(tmp_path, DATA_FILE)


def generate_salt(length: int = 16) -> bytes:
    return secrets.token_bytes(length)


def hash_secret(secret: str, salt: bytes) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return dk.hex()


def create_password_record(plain_password: str) -> Dict[str, Any]:
    salt = generate_salt()
    return {
        "algo": "pbkdf2_sha256",
        "iterations": PBKDF2_ITERATIONS,
        "salt": salt.hex(),
        "hash": hash_secret(plain_password, salt),
    }


def verify_password(plain_password: str, record: Dict[str, Any]) -> bool:
    try:
        salt = bytes.fromhex(record["salt"])  # type: ignore[index]
        expected = record["hash"]  # type: ignore[index]
        iterations = int(record.get("iterations", PBKDF2_ITERATIONS))
        dk = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt, iterations)
        return secrets.compare_digest(dk.hex(), expected)
    except Exception:
        return False


def is_strong_password(password: str) -> bool:
    if len(password) < 8:
        return False
    if not re.search(r"[A-Z]", password):
        return False
    if not re.search(r"[a-z]", password):
        return False
    if not re.search(r"[0-9]", password):
        return False
    if not re.search(r"[^A-Za-z0-9]", password):
        return False
    return True


def prompt_nonempty(prompt: str) -> str:
    while True:
        value = input(prompt).strip()
        if value:
            return value
        print("Input cannot be empty. Please try again.")


def register(db: Dict[str, Any]) -> None:
    print("\n=== Register ===")
    username = prompt_nonempty("Choose a username: ")
    if username in db["users"]:
        print("Username already exists. Try a different one.")
        return

    # Strong password enforcement
    while True:
        password = prompt_nonempty("Choose a password: ")
        if not is_strong_password(password):
            print("Weak Password, try again!")
            continue
        confirm = prompt_nonempty("Confirm password: ")
        if password != confirm:
            print("Passwords do not match. Try again.")
            continue
        break

    print("Set a security question for password recovery (e.g., Favorite color?):")
    sec_q = prompt_nonempty("Security Question: ")
    sec_a = prompt_nonempty("Your Answer (case-sensitive): ")

    pw_record = create_password_record(password)
    sa_salt = generate_salt()
    sa_hash = hash_secret(sec_a, sa_salt)

    db["users"][username] = {
        "password": pw_record,
        "balance": 0.0,
        "transactions": [],
        "security": {
            "question": sec_q,
            "salt": sa_salt.hex(),
            "hash": sa_hash,
            "iterations": PBKDF2_ITERATIONS,
        },
        "temp_pin": None,
    }
    save_db(db)
    print(f"Account created for '{username}'. You can now login.")


def login(db: Dict[str, Any]) -> Optional[str]:
    print("\n=== Login ===")
    username = prompt_nonempty("Username: ")
    password = prompt_nonempty("Password: ")
    user = db["users"].get(username)
    if not user:
        print("Invalid username or password.")
        return None
    if not verify_password(password, user.get("password", {})):
        print("Invalid username or password.")
        return None
    print(f"Welcome, {username}!")
    return username


def forgot_password(db: Dict[str, Any]) -> None:
    print("\n=== Forgot Password ===")
    username = prompt_nonempty("Username: ")
    user = db["users"].get(username)
    if not user:
        print("No such user.")
        return

    print("""Choose recovery method:
1) Answer security question
2) Generate temporary PIN (valid for 10 minutes)""")
    choice = input("Select option (1/2): ").strip()
    if choice == "1":
        sec = user.get("security", {})
        question = sec.get("question", "Security question not set.")
        print(f"Question: {question}")
        answer = prompt_nonempty("Answer: ")
        try:
            salt = bytes.fromhex(sec.get("salt", ""))
            expected = sec.get("hash", "")
            iterations = int(sec.get("iterations", PBKDF2_ITERATIONS))
            dk = hashlib.pbkdf2_hmac("sha256", answer.encode("utf-8"), salt, iterations)
            ok = secrets.compare_digest(dk.hex(), expected)
        except Exception:
            ok = False
        if not ok:
            print("Incorrect answer.")
            return
        _reset_password_flow(db, username)
    elif choice == "2":
        pin = f"{secrets.randbelow(1_000_000):06d}"
        expires_at = (datetime.utcnow() + timedelta(minutes=TEMP_PIN_TTL_MINUTES)).isoformat()
        user["temp_pin"] = {"pin": pin, "expires_at": expires_at}
        save_db(db)
        print("Temporary PIN generated.")
        print("Your PIN (save it now):", pin)
        print("Use it within 10 minutes to reset your password.")

        entered = prompt_nonempty("Enter the PIN to proceed: ")
        if _verify_temp_pin(user, entered):
            _clear_temp_pin(user)
            save_db(db)
            _reset_password_flow(db, username)
        else:
            print("Invalid or expired PIN.")
    else:
        print("Invalid choice.")


def _verify_temp_pin(user: Dict[str, Any], pin: str) -> bool:
    info = user.get("temp_pin")
    if not info:
        return False
    try:
        expires_at = datetime.fromisoformat(info["expires_at"])  # type: ignore[index]
        if datetime.utcnow() > expires_at:
            return False
        return secrets.compare_digest(str(info["pin"]), pin)  # type: ignore[index]
    except Exception:
        return False


def _clear_temp_pin(user: Dict[str, Any]) -> None:
    user["temp_pin"] = None


def _reset_password_flow(db: Dict[str, Any], username: str) -> None:
    print("\n-- Reset Password --")
    while True:
        new_pw = prompt_nonempty("New password: ")
        if not is_strong_password(new_pw):
            print("Weak Password, try again!")
            continue
        confirm = prompt_nonempty("Confirm new password: ")
        if new_pw != confirm:
            print("Passwords do not match. Try again.")
            continue
        break
    db["users"][username]["password"] = create_password_record(new_pw)
    save_db(db)
    print("Password has been reset successfully.")


def change_password(db: Dict[str, Any], username: str) -> None:
    print("\n=== Change Password ===")
    current = prompt_nonempty("Current password: ")
    user = db["users"].get(username)
    if not user or not verify_password(current, user.get("password", {})):
        print("Current password is incorrect.")
        return
    while True:
        new_pw = prompt_nonempty("New password: ")
        if not is_strong_password(new_pw):
            print("Weak Password, try again!")
            continue
        if new_pw == current:
            print("New password must be different from current.")
            continue
        confirm = prompt_nonempty("Confirm new password: ")
        if new_pw != confirm:
            print("Passwords do not match. Try again.")
            continue
        break
    user["password"] = create_password_record(new_pw)
    save_db(db)
    print("Password changed successfully.")


def record_transaction(user: Dict[str, Any], ttype: str, amount: float, balance_after: float) -> None:
    entry = {
        "time": datetime.utcnow().isoformat(timespec="seconds") + "Z",
        "type": ttype,
        "amount": round(amount, 2),
        "balance": round(balance_after, 2),
    }
    txns: List[Dict[str, Any]] = user.get("transactions", [])
    txns.append(entry)
    # Keep only the last N transactions
    if len(txns) > MAX_TRANSACTIONS_TO_KEEP:
        txns[:] = txns[-MAX_TRANSACTIONS_TO_KEEP:]
    user["transactions"] = txns


def check_balance(db: Dict[str, Any], username: str) -> None:
    user = db["users"].get(username)
    if not user:
        print("Session error: user not found. Please login again.")
        return
    balance_raw = user.get("balance", 0.0)
    try:
        balance = float(balance_raw)
    except (TypeError, ValueError):
        balance = 0.0
        user["balance"] = balance
        save_db(db)
    print(f"Current Balance: ${balance:.2f}")


def deposit(db: Dict[str, Any], username: str) -> None:
    user = db["users"][username]
    try:
        amount_str = prompt_nonempty("Enter amount to deposit: ")
        amount = float(amount_str)
    except ValueError:
        print("Invalid amount.")
        return
    if amount <= 0:
        print("Amount must be positive.")
        return
    user["balance"] = round(float(user.get("balance", 0.0)) + amount, 2)
    record_transaction(user, "DEPOSIT", amount, user["balance"])
    save_db(db)
    print(f"Deposited ${amount:.2f}. New balance: ${user['balance']:.2f}")


def withdraw(db: Dict[str, Any], username: str) -> None:
    user = db["users"][username]
    try:
        amount_str = prompt_nonempty("Enter amount to withdraw: ")
        amount = float(amount_str)
    except ValueError:
        print("Invalid amount.")
        return
    if amount <= 0:
        print("Amount must be positive.")
        return
    balance = float(user.get("balance", 0.0))
    if amount > balance:
        print("Insufficient funds.")
        return
    user["balance"] = round(balance - amount, 2)
    record_transaction(user, "WITHDRAW", amount, user["balance"])
    save_db(db)
    print(f"Withdrew ${amount:.2f}. New balance: ${user['balance']:.2f}")


def show_transactions(db: Dict[str, Any], username: str) -> None:
    user = db["users"][username]
    txns: List[Dict[str, Any]] = user.get("transactions", [])
    if not txns:
        print("No transactions yet.")
        return
    print("\n--- Transaction History (latest first) ---")
    for entry in reversed(txns):
        print(f"[{entry['time']}] {entry['type']}: ${entry['amount']:.2f} -> Bal ${entry['balance']:.2f}")


def auth_menu(db: Dict[str, Any]) -> Optional[str]:
    while True:
        print("\n===== BANK MANAGEMENT SYSTEM =====")
        print("1) Register")
        print("2) Login")
        print("3) Forgot Password")
        print("4) Exit")
        choice = input("Select option: ").strip()
        if choice == "1":
            register(db)
        elif choice == "2":
            user = login(db)
            if user:
                return user
        elif choice == "3":
            forgot_password(db)
        elif choice == "4":
            return None
        else:
            print("Invalid option. Try again.")


def banking_menu(db: Dict[str, Any], username: str) -> None:
    while True:
        print(f"\n===== Welcome {username} =====")
        print("1) Check Balance")
        print("2) Deposit")
        print("3) Withdraw")
        print("4) Transaction History")
        print("5) Change Password")
        print("6) Logout")
        choice = input("Select option: ").strip()
        if choice == "1":
            check_balance(db, username)
        elif choice == "2":
            deposit(db, username)
        elif choice == "3":
            withdraw(db, username)
        elif choice == "4":
            show_transactions(db, username)
        elif choice == "5":
            change_password(db, username)
        elif choice == "6":
            print("Logged out.")
            return
        else:
            print("Invalid option. Try again.")


def main() -> None:
    db = load_db()
    while True:
        user = auth_menu(db)
        if user is None:
            print("Goodbye!")
            break
        banking_menu(db, user)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nExiting...")
        sys.exit(0)


