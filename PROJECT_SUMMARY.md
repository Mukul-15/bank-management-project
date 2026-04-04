# 📜 Project Summary: Bank Management System

This document provides a comprehensive overview of the Bank Management System project, specifically designed for portfolios and technical showcases.

---

## 🏷️ Title
**Bank Management System (SQL & Precision Edition)**

## 🌐 Overview
A secure, terminal-based banking application engineered to simulate a real-world financial environment. It prioritizes **data integrity**, **cryptographic security**, and **administrative transparency**, moving away from simple file storage to a robust relational database architecture.

## ⚖️ Problem & Solution

### **The Problems**
1.  **Financial Inaccuracy**: Standard programming floats (like `0.1 + 0.2`) produce rounding errors that are unacceptable in banking.
2.  **Data Fragility**: Using flat JSON files lacks **ACID compliance** (Atomicity, Consistency, Isolation, Durability), leading to data loss during crashes or concurrent access.
3.  **Oversight Gaps**: No way to track failed logins or administrative actions, leaving the system vulnerable to undetected tampering.

### **The Solutions**
1.  **Decimal Precision**: Implemented the `decimal.Decimal` module for all monetary operations, ensuring mathematical exactness to the penny.
2.  **SQL Migration**: Built a **SQLite3** backend to handle relational data and atomic transactions, ensuring that money transfers either succeed completely or fail gracefully with no "lost" funds.
3.  **Admin Suite**: Developed a secure administrative layer with **Audit Logs** and batch interest calculation tools.

---

## 🛠️ Tech Details
-   **Language**: Python 3 (Standard Library)
-   **Database**: SQLite3 (Relational)
-   **Math Engine**: `decimal` (Fixed-point arithmetic)
-   **Security**: `hashlib` (PBKDF2-HMAC-SHA256), `secrets` (CSPRNG salts/PINs)

---

## ✨ Key Features (Top 4)
1.  **Atomic Money Transfers**: Implemented multi-step transfers wrapped in `BEGIN/COMMIT` SQL blocks. This prevents "phantom money" errors where one account is debited but another isn't credited.
2.  **Admin Audit Monitoring**: An automated logging system that records every failed login and administrative change, providing a clear security audit trail.
3.  **Secure Account Recovery**: A dual-factor recovery system allowing users to reset passwords via encrypted security questions or time-expiring temporary PINs.
4.  **Intelligent Auto-Migration**: Built a lifecycle manager that detects legacy JSON data and automatically migrates it to the SQL schema, including schema-evolution handling for existing databases.

---

## 🧠 Challenges Faced
-   **Schema Evolution**: One major challenge was updating the live database when new features (like the Admin role) were added. I solved this by implementing a **PRAGMA check** and automated `ALTER TABLE` logic in the startup sequence.
-   **Type Casting**: Maintaining precision while moving data between SQL (which often stores numbers as floats or strings) and Python. I resolved this by storing balances as `VARCHAR` to keep the exact decimal representation.

---

## 💡 Learnings
-   **Database Integrity**: Gained a deep understanding of **SQL Transactions** and how they are critical for preventing data corruption in financial apps.
-   **Security First Design**: Learned the importance of salting every hash and using `secrets.compare_digest` to prevent timing attacks.
-   **Defensive Programming**: Realized that in banking systems, "hoping for the best" isn't an option; every input must be validated and every error must have a rollback plan.
