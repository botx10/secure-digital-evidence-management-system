# Secure Digital Evidence Management System (DEMS)

A production-quality digital forensics platform for secure evidence storage, encryption, and chain of custody tracking.

## Features
- **AES-256 (Fernet) Encryption**: All evidence payloads are encrypted before being stored on disk.
- **Forensic Integrity (SHA-256)**: Automatic hashing of original content to detect any tampering.
- **Role-Based Access Control (RBAC)**: Distinct permissions for Investigators (Full access) and Analysts (Read-only + Verify).
- **Immutable Audit Logs**: Full digital chain of custody tracking every action (view, download, verify, delete).
- **Cyber-Terminal UI**: Professional dark-mode interface designed for security operations.

## Technology Stack
- **Backend**: Python Flask, Flask-SQLAlchemy
- **Database**: SQLite
- **Security**: Cryptography (Fernet), hashlib (SHA-256), Werkzeug (Password Hashing)
- **Frontend**: Jinja2 Templates, Tailwind CSS, Lucide-style SVG Icons

## Setup & Installation

### Requirements
- Python 3.10+
- Flask and other dependencies listed in `requirements.txt`

### Local Setup
1. Clone the repository.
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Set environment variables (optional):
   - `FLASK_SECRET_KEY`: Security key for session management.
   - `DEMS_ENCRYPTION_KEY`: Persistent Fernet key for file encryption.
4. Run the application:
   ```bash
   python app.py
   ```
5. Access the portal at `http://localhost:3000`.

## Demo Credentials
- **Admin**: admin_sys / admin123
- **Investigator**: investigator / inv123
- **Analyst**: analyst / analyst123

## Security Architecture
The system follows a "Defense in Depth" approach:
1. **Authentication**: Secure password hashing using Werkzeug.
2. **Authorization**: Strict role-based routing.
3. **Data Protection**: AES-256 Symmetric encryption for file content.
4. **Accountability**: Every interaction with evidence is logged to an immutable audit trail.
