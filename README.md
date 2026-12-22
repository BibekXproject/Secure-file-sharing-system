# Secure File Sharing System

An enterprise-grade cryptographic file exchange platform designed with zero-trust architecture, role-based access control, automated file lifecycle expiration, and time-based two-factor authentication.

---

## 1. System Specifications

- **Frontend**: HTML5, CSS3, JavaScript (Strict design system: no purple gradients, no emojis, no pill-shaped buttons, no em dashes, explicit concrete technical copy).
- **Backend**: Python 3 with Django and Virtual Environment (`venv`).
- **Database**: MySQL (PyMySQL driver with automatic schema initialization and SQLite development fallback).
- **Encryption Algorithm**: Authenticated AES-256-GCM (Galois/Counter Mode) with 256-bit Data Encryption Keys (DEK), 96-bit unique nonces, SHA-256 bit-level integrity verification, and Master Key wrapping.
- **Two-Factor Authentication (2FA)**: Google Authenticator (RFC 6238 TOTP with 30-second rotating HMAC-SHA1 codes) mandatory for System Administrators.
- **Data Lifecycle**: Strict 24-hour (1 day) automatic file and link expiration policy.

---

## 2. Role-Based Access Control Architecture

The platform provides 3 distinct roles with separate authentication portals:

### A. Sender Role
- Dedicated Sender portal login (`/login/sender/`) and registration (`/register/sender/`).
- Upload files of any format: in-memory AES-256-GCM encryption before disk persistence.
- Generate high-entropy 32-character secure share links.
- Set receiver permissions: View Only or View and Download.
- Enforce 24-hour expiration lifecycles (customizable in hours).
- Optional passkey protection for individual share links.
- Manage shared files: revoke links, monitor download counts, delete files permanently.
- Inspect file-specific cryptographic audit logs.

### B. Receiver Role
- Dedicated Receiver portal login (`/login/receiver/`) and registration (`/register/receiver/`).
- Direct dashboard listing all files explicitly assigned to the receiver.
- Fast access bar to enter 32-character share tokens.
- Access rights verification: validates expiration status, download limits, and moderation flags.
- On-the-fly in-memory AES-256-GCM decryption with SHA-256 verification upon download.
- Report or block suspicious files (flagging malware, phishing, or policy violations).
- Personal activity logs and cryptographic audit trail.

### C. System Administrator Role
- Dedicated Admin security login portal (`/login/admin/`).
- Two-Factor Authentication gate: mandatory 6-digit Google Authenticator TOTP verification.
- User management: review registered senders and receivers, toggle activation status.
- Master cryptographic file registry: monitor all encrypted payloads, block compromised files, or delete payloads.
- Security incident report queue: review receiver reports, block malicious files, or dismiss false positives.
- Enterprise audit trail: complete chronological stream of all system logins, 2FA authorizations, uploads, encryptions, decryptions, downloads, and reports.

---

## 3. Cryptographic Implementation Details

### Encryption Pipeline (Sender Upload):
1. Sender selects a raw file in the browser.
2. The server reads the raw byte stream into memory.
3. A unique 256-bit symmetric AES key is generated: `AESGCM.generate_key(bit_length=256)`.
4. A random 96-bit (12-byte) initialization vector (nonce) is generated: `os.urandom(12)`.
5. The raw file is encrypted via `AESGCM.encrypt(nonce, data, associated_data=None)`.
6. A SHA-256 hash of the unencrypted file is computed for integrity verification.
7. The file AES key is wrapped (encrypted) with the server's Master Encryption Key.
8. Only the encrypted ciphertext is saved to `media/secure_vault/<filename>.enc`.
9. The original unencrypted file is never written to disk.

### Decryption Pipeline (Receiver Download):
1. Receiver requests download via share token.
2. System checks: Is file blocked? Is share active? Has the 24-hour expiry passed? Has download limit reached?
3. File AES key is decrypted using the Master Encryption Key.
4. Ciphertext is loaded and decrypted in memory using AES-256-GCM and the stored nonce.
5. Decrypted plaintext is hashed with SHA-256 and matched against the stored fingerprint.
6. If integrity matches, the decrypted byte stream is transmitted to the client with the original filename.
7. The event is recorded in the immutable audit log.

---

## 4. Setup and Installation Guide

### Prerequisites
- Python 3.10 or higher.
- MySQL Server (via XAMPP, WAMP, Laragon, Docker, or native Windows MySQL service).

### Step 1: Clone or Navigate to Directory
```powershell
cd "c:\Users\User\OneDrive\Desktop\secure file sharing system"
```

### Step 2: Activate the Virtual Environment
The virtual environment is located in `venv`:
```powershell
.\venv\Scripts\Activate.ps1
```

If execution of scripts is restricted in PowerShell, run:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\venv\Scripts\Activate.ps1
```

### Step 3: Install Required Dependencies
```powershell
pip install -r requirements.txt
```

### Step 4: Configure Database Settings
Edit `.env` to configure your MySQL database credentials:
```ini
DB_ENGINE=mysql
DB_NAME=secure_file_share
DB_USER=root
DB_PASSWORD=
DB_HOST=localhost
DB_PORT=3306
```

To test and verify your MySQL connection and auto-create the database:
```powershell
python setup_mysql.py
```
*(Note: If MySQL is not currently running, the system will automatically operate using SQLite development fallback, ensuring zero crashes while you start your MySQL service).*

### Step 5: Run Database Migrations
```powershell
python manage.py makemigrations
python manage.py migrate
```

### Step 6: Seed Demonstration Accounts
Populate the initial roles, demo accounts, and a sample AES-256 encrypted file:
```powershell
python seed_demo_data.py
```

### Step 7: Run Automated Test Suite
Verify that all cryptographic functions, role gates, TOTP validations, and 24-hour expiration tests pass:
```powershell
python manage.py test
```

### Step 8: Start the Development Server
```powershell
python manage.py runserver
```
Access the system in your browser at:
`http://127.0.0.1:8000/`

### Optional: Local Wi-Fi Access with Domain Name
To expose the server across the same Wi-Fi network under `http://securefilesharingsystem:8000/`:
1. Run `setup_wifi_access.bat` as Administrator (adds the local hosts entry and allows TCP port 8000 in Windows Firewall).
2. Start Django bound to all interfaces:
```powershell
python manage.py runserver 0.0.0.0:8000
```

---

## 5. Pre-configured Demonstration Accounts

| Role | Username | Password | 2FA Details |
| :--- | :--- | :--- | :--- |
| **System Administrator** | `admin` | `admin123` | Google Authenticator TOTP Secret: `ZAARJR2GVGTJSLA5QQ3EOGTBP2UME2VN` |
| **Sender** | `sender_alice` | `SenderPass123!` | No 2FA required (Standard Sender Portal) |
| **Receiver** | `receiver_bob` | `ReceiverPass123!` | No 2FA required (Standard Receiver Portal) |

### Enrolling Google Authenticator for Admin:
1. Log into `/login/admin/` with username `admin` and password `admin123`.
2. Scan the generated QR code in your Google Authenticator mobile app (or enter the base32 secret `ZAARJR2GVGTJSLA5QQ3EOGTBP2UME2VN`).
3. Enter the dynamic 6-digit code to access the Admin Security Portal.

---

## 6. Project File Structure

```
secure file sharing system/
│
├── .env                       # Environment variables and MySQL credentials
├── .env.example               # Example template for environment config
├── manage.py                  # Django administrative utility
├── requirements.txt           # Python dependencies
├── seed_demo_data.py          # Seeding script for users, roles, and test AES file
├── setup_mysql.py             # Script to verify MySQL connection and auto-create DB
├── README.md                  # Comprehensive system documentation
│
├── secure_share/              # Django core configuration
│   ├── __init__.py            # PyMySQL integration setup
│   ├── settings.py            # Main settings (MySQL config, crypto keys, session)
│   ├── urls.py                # Root URL router
│   └── wsgi.py
│
├── fileshare/                 # Main cryptographic file sharing application
│   ├── admin.py               # Django standard admin registrations
│   ├── apps.py                # App configuration and signal registry
│   ├── crypto.py              # AES-256-GCM encryption, decryption, and key wrapping
│   ├── decorators.py          # Sender, Receiver, and Admin 2FA gate decorators
│   ├── forms.py               # Form definitions for upload, sharing, reports, login
│   ├── models.py              # UserProfile, SecureFile, FileShare, FileReport, ActivityLog
│   ├── signals.py             # Automatic UserProfile creation signal
│   ├── tests.py               # Automated unit and integration tests (11 tests)
│   ├── urls.py                # Application URL routes
│   ├── utils.py               # TOTP generator, QR code builder, audit logger
│   └── views.py               # Sender, Receiver, Admin, and 2FA controller views
│
├── static/                    # Frontend assets
│   ├── css/
│   │   └── style.css          # Design system (Strict compliance: no purple, no pill buttons)
│   └── js/
│       └── main.js            # Dropzone, copy-link feedback, countdown timers
│
├── templates/                 # HTML5 template architecture
│   ├── base.html              # Core navigation layout and clean SVG icons
│   ├── home.html              # Concrete technical landing gateway
│   ├── auth/                  # Role logins, registrations, TOTP setup & verify, profile
│   ├── sender/                # Sender dashboard, upload form, file details, share links
│   ├── receiver/              # Receiver dashboard, access gate, decrypt & download, logs
│   └── admin_portal/          # Admin dashboard, user management, files, reports, audit logs
│
└── media/
    └── secure_vault/          # Cryptographically encrypted files (*.enc)
```
"# Secure-file-sharing-system" 
