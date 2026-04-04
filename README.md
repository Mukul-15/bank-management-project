# 🏦 Bank Management System (Core SQL & Precision Edition)

A robust, terminal-based Bank Management System built with **Python** and **SQLite3**. 
This project focuses on industry-standard practices for financial data integrity, security, and administrative oversight.

---

## 💎 Key Features

### 1. High-Precision Financials
Avoids common floating-point errors by using the Python `decimal.Decimal` module for all monetary operations. 
-   **No Rounding Errors**: Every penny is accounted for.
-   **String-to-Decimal Logic**: Balances are stored as strings in the database to preserve precision and converted back to `Decimal` objects during runtime.

### 2. Robust SQL Architecture (SQLite3)
Relational data storage replaces flat-file JSON formats.
-   **Relational Schema**: Separate `users`, `transactions`, and `admin_logs` tables.
-   **Atomic Transactions**: Money transfers are executed within a single SQL transaction block (`BEGIN/COMMIT`). If any part fails, the entire operation is rolled back.
-   **Parameterized Queries**: Full protection against SQL Injection attacks.

### 3. Progressive Security
-   **PBKDF2 Hashing**: Passwords and security answers are hashed using `PBKDF2-HMAC-SHA256` with 200,000 iterations.
-   **Cryptographic Salts**: Every user has a unique 16-byte random salt.
-   **Account Recovery**: Dual-path recovery via security questions or a time-limited temporary PIN.

### 4. Admin Suite & Audit Logs
-   **Administrative Oversight**: A dedicated menu for admins to view system logs and account summaries.
-   **Batch Processing**: Apply custom interest rates to all non-admin accounts in a single batch SQL update.
-   **Audit Trail**: Every failed login and administrative action is logged to the `admin_logs` table for security auditing.

---

## 🚀 Getting Started

### Prerequisites
-   Python 3.8+
-   Standard Library only (No external dependencies required)

### How to Run
1.  Clone the repository.
2.  Navigate to the directory in your terminal.
3.  Run the command:
    ```bash
    python bank_management.py
    ```

### 🔐 Admin Access
For demonstration purposes, the system initializes with a default administrator:
-   **Username**: `admin`
-   **Password**: `admin@bank123`

---

## 🔄 Automatic Migration
The system includes built-in logic to detect old `users.json` files and automatically migrate all user data and history into the new SQL database upon the first run. The old file is safely renamed to `users.json.migrated`.

---

## 🛠️ Tech Stack
-   **Language**: Python 3
-   **Database**: SQLite3
-   **Precision**: `decimal` module
-   **Security**: `hashlib`, `secrets`
