# Secure Cloud Storage System with Dual Access Control

## Overview
A comprehensive, intermediate-level secure cloud storage application built with Python and Flask. It features secure user authentication, role-based access control (RBAC), AES-256 file encryption at rest, and suspicious activity monitoring. 

## Key Features
- **Secure Authentication:** `bcrypt` password hashing to protect user credentials.
- **Role-Based Access Control (RBAC):** Tiered permission levels (Admin, User, Guest) enforced via custom route decorators.
- **Dual Access Control:** Users only have access to files they own or files explicitly shared with them via the database.
- **Encryption at Rest:** Uploaded files are mathematically scrambled using AES-256 (`cryptography.fernet`) before being saved to the server. Files are decrypted dynamically in-memory upon authorized download.
- **Security Monitoring (SOC):** Admin dashboard to monitor global system activity, detecting rule-based anomalies like brute-force login attempts and unauthorized file access.

## Tech Stack
- **Frontend:** HTML5, CSS3, Bootstrap 5, Jinja2
- **Backend:** Python, Flask, Flask-Login, Flask-SQLAlchemy
- **Database:** SQLite (Easily migratable to PostgreSQL/MySQL)
- **Security:** bcrypt, cryptography (AES), Werkzeug secure_filename

## How to Run Locally
1. Clone the repository.
2. Create a virtual environment: `python -m venv venv`
3. Activate the virtual environment:
   - Windows: `.\venv\Scripts\activate`
   - Mac/Linux: `source venv/bin/activate`
4. Install dependencies: `pip install -r requirements.txt`
5. Run the application: `python app.py`
6. Access the application at `http://127.0.0.1:5000`

## Future Scope
- Integration with AWS S3 for scalable cloud storage.
- Machine Learning models for advanced anomaly detection.
- Multi-Factor Authentication (MFA/2FA).
