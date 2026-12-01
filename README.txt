# Secure Cloud-Based Resume Analysis and Job Recommendation System

## Run locally (Windows / VS Code)
1. Extract this ZIP.
2. Open the extracted `secure_resume_system` folder in VS Code.
3. Open Terminal → New Terminal.
4. Run:
   `py -m venv venv`
   `venv\Scripts\activate`
   `py -m pip install -r requirements.txt`
   `py app.py`
5. Open `http://127.0.0.1:5000`

## First login
- Username: `admin`
- Password: `Admin@12345`
- Change the default admin password before any real deployment. This starter project does not yet provide an in-app admin password-change screen; change it in the database or add that workflow before deployment.

## Included implementation
- PDF/DOCX upload with extension allowlist, secure filename, 5 MB cap, extraction and empty-text rejection.
- PII/DLP pattern screening, suspicious instruction/Unicode checks, risk and trust scores, risk-adaptive quarantine.
- SHA-256 integrity metadata and verification after decryption.
- Fernet authenticated encryption at rest when `cryptography` is installed; app explicitly reports if unavailable.
- SQLite user accounts, password hashing, user-scoped resume access, admin role, audit trail.
- Resume sections, contact extraction, skill detection, role match, gap list, readiness-style priority list, score.
- TF-IDF + Logistic Regression demo model; admin can train it.
- Optional TensorFlow detection/status for a separate deep-learning experiment.
- User report and admin dashboard.

## Important limitations
This is a college-project prototype, not a production recruitment or cloud platform. The model uses a tiny illustrative labelled corpus; its predictions are not validated and must not be used to make real hiring decisions. The deep-learning portion is an optional environment check, not a trained neural network. Cloud storage is represented by local encrypted storage; no external cloud provider is connected. PII detection is pattern-based and can produce false positives/negatives. PDF/DOCX parsing does not inspect every embedded object, macro, image, metadata field, or hidden layer. The current integrity verification compares the decrypted bytes against the original upload hash. Review and penetration-test before deployment.

## Project files
- `app.py`: Flask backend
- `templates/`: HTML views
- `data/`: created automatically for SQLite, encryption key, encrypted uploads, quarantine, model
