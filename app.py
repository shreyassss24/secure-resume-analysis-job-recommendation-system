import os, re, json, uuid, hashlib, logging, secrets, sqlite3, mimetypes
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file, abort
import pdfplumber
from docx import Document

# Optional ML dependencies. The app still works with the transparent rule-based fallback.
try:
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import accuracy_score
    import joblib
    SKLEARN_OK = True
except Exception:
    SKLEARN_OK = False

try:
    from cryptography.fernet import Fernet
    CRYPTO_OK = True
except Exception:
    CRYPTO_OK = False

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
UPLOADS = DATA / "encrypted_uploads"
QUARANTINE = DATA / "quarantine"
MODELS = DATA / "models"
for folder in (DATA, UPLOADS, QUARANTINE, MODELS):
    folder.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["UPLOAD_EXTENSIONS"] = {".pdf", ".docx"}

DB = DATA / "app.db"
KEY_FILE = DATA / "storage.key"
if CRYPTO_OK:
    if not KEY_FILE.exists():
        KEY_FILE.write_bytes(Fernet.generate_key())
    FERNET = Fernet(KEY_FILE.read_bytes())
else:
    FERNET = None

SKILLS = [
    "python","c++","java","sql","html","css","javascript","flask","pandas",
    "machine learning","git","tensorflow","docker","mongodb","react","linux",
    "aws","azure","networking","wireshark","cryptography","firewalls","kubernetes",
    "terraform","rest api","node.js","data analysis","deep learning","linux administration"
]
JOB_ROLES = {
    "Python Developer":["python","flask","git","sql"],
    "Data Analyst":["python","sql","pandas","data analysis"],
    "Machine Learning Engineer":["python","pandas","machine learning","tensorflow"],
    "Backend Developer":["python","flask","sql","git","rest api"],
    "Frontend Developer":["html","css","javascript","react"],
    "Full Stack Developer":["html","css","javascript","react","python","sql"],
    "Data Scientist":["python","sql","pandas","machine learning"],
    "Cyber Security Analyst":["python","linux","networking","wireshark","cryptography"],
    "DevOps Engineer":["python","git","docker","kubernetes","terraform"],
    "Cloud Engineer":["python","docker","aws","azure","linux"],
    "Software Engineer":["python","java","sql","git"],
    "Database Developer":["sql","python","mongodb"]
}
# Small transparent labelled corpus for a reproducible demo model, not a production hiring model.
TRAINING = [
    ("python flask api backend sql git developer", "Backend Developer"),
    ("python django rest api database backend", "Backend Developer"),
    ("python pandas analytics sql dashboard", "Data Analyst"),
    ("python excel statistics data visualization", "Data Analyst"),
    ("python tensorflow machine learning pandas model", "Data Scientist"),
    ("python sklearn deep learning neural networks", "Data Scientist"),
    ("html css javascript react frontend web design", "Software Engineer"),
    ("python java algorithms sql software engineering", "Software Engineer"),
    ("python django flask programming development", "Python Developer"),
    ("python numpy pandas automation scripting", "Python Developer"),
    ("linux networking wireshark cryptography security", "Cyber Security Analyst"),
    ("firewall siem soc incident response vulnerability", "Cyber Security Analyst"),
    ("aws azure docker cloud infrastructure linux", "Cloud Engineer"),
    ("python docker kubernetes aws deployment", "DevOps Engineer"),
    ("sql python mongodb database queries", "Database Developer"),
    ("mysql postgresql database management sql", "Database Developer"),
]

def db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT DEFAULT 'user', created TEXT);
        CREATE TABLE IF NOT EXISTS resumes(id TEXT PRIMARY KEY, user_id INTEGER, filename TEXT, stored_path TEXT, sha256 TEXT, trust INTEGER, risk INTEGER, status TEXT, created TEXT, report TEXT, FOREIGN KEY(user_id) REFERENCES users(id));
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, user_id INTEGER, event TEXT, details TEXT, created TEXT);
        """)
        if not c.execute("SELECT id FROM users WHERE username='admin'").fetchone():
            c.execute("INSERT INTO users(username,password,role,created) VALUES(?,?,?,?)",
                      ("admin", generate_password_hash(os.environ["ADMIN_INITIAL_PASSWORD"]), "admin", datetime.utcnow().isoformat()))
init_db()

def audit(event, details="", user_id=None):
    with db() as c:
        c.execute("INSERT INTO audit(user_id,event,details,created) VALUES(?,?,?,?)",
                  (user_id if user_id is not None else session.get("uid"), event, str(details)[:1000], datetime.utcnow().isoformat()))

def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not session.get("uid"):
            return redirect(url_for("login"))
        return fn(*a, **kw)
    return wrapper

def admin_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if session.get("role") != "admin":
            abort(403)
        return fn(*a, **kw)
    return wrapper

def extract_text(path, ext):
    if ext == ".pdf":
        with pdfplumber.open(path) as pdf:
            return "\n".join(p.extract_text() or "" for p in pdf.pages)
    doc = Document(path)
    chunks = [p.text for p in doc.paragraphs]
    for table in doc.tables:
        for row in table.rows:
            chunks.append(" | ".join(cell.text for cell in row.cells))
    return "\n".join(chunks)

def normalize(s):
    return re.sub(r"\s+", " ", s or "").strip()

def detect_skills(text):
    low = text.lower()
    return sorted([s for s in SKILLS if re.search(r"(?<![\w+#])" + re.escape(s) + r"(?![\w+#])", low)])

def detect_pii(text):
    checks = {
        "Aadhaar-like number": r"\b\d{4}\s?\d{4}\s?\d{4}\b",
        "PAN-like number": r"\b[A-Z]{5}\d{4}[A-Z]\b",
        "Phone number": r"(?<!\d)(?:\+91[- ]?)?[6-9]\d{9}(?!\d)",
        "Email address": r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
        "Possible bank/account number": r"\b\d{9,18}\b",
        "API key/token pattern": r"(?i)\b(api[_-]?key|secret|access[_-]?token)\s*[:=]\s*\S+",
        "Password-like text": r"(?i)\b(password|passwd)\s*[:=]\s*\S+",
    }
    findings = []
    for label, pattern in checks.items():
        if re.search(pattern, text, re.I):
            findings.append(label)
    return findings

def adversarial_scan(text, filename):
    flags = []
    if "\u200b" in text or "\u200c" in text or "\ufeff" in text:
        flags.append("Zero-width or invisible Unicode characters")
    patterns = [r"ignore (all )?previous instructions", r"reveal (the )?system prompt",
                r"disregard (all )?rules", r"send .* credentials", r"override .* instructions"]
    if any(re.search(p, text, re.I) for p in patterns):
        flags.append("Suspicious instruction / prompt-injection wording")
    if len(text) > 250000:
        flags.append("Unusually large extracted text")
    if not text.strip():
        flags.append("No extractable text")
    if re.search(r"[<>]{8,}", text):
        flags.append("Unusual repeated markup characters")
    return flags

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def store_encrypted(source_path, dest_path):
    raw = Path(source_path).read_bytes()
    if FERNET:
        Path(dest_path).write_bytes(FERNET.encrypt(raw))
        return "AES-style Fernet authenticated encryption"
    # Explicit fallback: no encryption; never present as encrypted.
    Path(dest_path).write_bytes(raw)
    return "Encryption unavailable: stored without encryption (install cryptography)"

def read_encrypted(path):
    raw = Path(path).read_bytes()
    return FERNET.decrypt(raw) if FERNET else raw

def recommendations(skills, text):
    result = []
    for role, required in JOB_ROLES.items():
        matched = [x for x in required if x in skills]
        missing = [x for x in required if x not in skills]
        pct = round(100 * len(matched) / max(1, len(required)))
        result.append({"role": role, "match": pct, "matched": matched, "missing": missing})
    result.sort(key=lambda x: x["match"], reverse=True)
    return result

def train_ml():
    if not SKLEARN_OK:
        return {
            "status": "Not available",
            "reason": "Scikit-learn is required"
        }

    if not TRAINING:
        return {"status": "No training data"}

    x = [a for a, b in TRAINING]
    y = [b for a, b in TRAINING]

    if len(set(y)) < 2:
        return {"status": "Insufficient classes"}

    model = TfidfVectorizer(
        ngram_range=(1, 2),
        max_features=5000,
        sublinear_tf=True
    )

    X = model.fit_transform(x)

    clf = LogisticRegression(
        max_iter=2000,
        class_weight="balanced"
    )

    classes = set(y)
    test_count = int(len(y) * 0.25 + 0.999)

    accuracy = None

    if (
        all(y.count(label) >= 2 for label in classes)
        and test_count >= len(classes)
        and len(y) - test_count >= len(classes)
    ):
        X_train, X_test, y_train, y_test = train_test_split(
            X, y,
            test_size=0.25,
            random_state=42,
            stratify=y
        )

        test_model = LogisticRegression(
            max_iter=2000,
            class_weight="balanced"
        )

        test_model.fit(X_train, y_train)

        accuracy = round(
            accuracy_score(y_test, test_model.predict(X_test)) * 100,
            2
        )

    clf.fit(X, y)

    joblib.dump(
        (model, clf),
        MODELS / "job_model.joblib"
    )

    return {
        "status": "Trained",
        "training_samples": len(y),
        "classes": len(classes),
        "accuracy": accuracy
    }
    path = MODELS / "job_model.joblib"
    if SKLEARN_OK and path.exists():
        try:
            vec, clf = joblib.load(path)
            probs = clf.predict_proba(vec.transform([text]))[0]
            order = probs.argsort()[::-1][:3]
            return [{"role":str(clf.classes_[i]), "confidence":round(float(probs[i])*100)} for i in order]
        except Exception:
            pass
    return [{"role":x["role"],"confidence":x["match"]} for x in recommendations(detect_skills(text), text)[:3]]

def deep_learning_status():
    try:
        import tensorflow as tf
        return {"status":"TensorFlow available", "version":tf.__version__,
                "note":"DL runtime detected. Train a larger labelled dataset before using this as a validated classifier."}
    except Exception:
        return {"status":"Optional dependency missing", "note":"Install tensorflow to enable the optional neural-network experiment. Core app remains usable."}

def parse_sections(text):
    headings = {
        "education":["education","educational background","academic background"],
        "projects":["projects","project","academic projects","personal projects"],
        "experience":["experience","work experience","professional experience","internship","internships"],
        "certifications":["certifications","certification","certificates","licenses"],
        "summary":["summary","profile","professional summary","objective"]
    }
    lines = [normalize(x) for x in text.splitlines()]
    output = {}
    all_heads = {h for vals in headings.values() for h in vals}
    for key, aliases in headings.items():
        start = next((i+1 for i,line in enumerate(lines) if line.lower().rstrip(":") in aliases), None)
        vals = []
        if start is not None:
            for line in lines[start:]:
                if line and line.lower().rstrip(":") in all_heads: break
                if line: vals.append(line)
        output[key] = " • ".join(vals[:12]) if vals else "No clear information detected."
    return output

def contact_details(text):
    def find(pattern):
        m = re.search(pattern, text, re.I|re.M)
        return m.group(0).strip() if m else "Not Found"
    return {
        "email":find(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}"),
        "phone":find(r"(?:\+91[\s-]?)?[6-9]\d{9}"),
        "linkedin":find(r"(?:https?://)?(?:www\.)?linkedin\.com/[^\s|]+"),
        "github":find(r"(?:https?://)?(?:www\.)?github\.com/[^\s|]+"),
        "location":find(r"(?im)^\s*(?:location|address|city)\s*[:\-]?\s*.+$"),
        "name":next((x for x in map(normalize,text.splitlines()) if x and len(x.split())<=4 and "@" not in x and not re.search(r"\d{8}",x)), "Not Found")
    }

def security_report(text, file_hash):
    pii = detect_pii(text)
    threats = adversarial_scan(text, "")
    risk = min(100, len(pii)*12 + len(threats)*25)
    trust = max(0, 100-risk)
    status = "BLOCKED / QUARANTINED" if risk >= 60 else ("SANITIZE / REVIEW" if risk >= 25 else "LOW RISK")
    return {"pii_findings":pii,"threats":threats,"risk_score":risk,"trust_score":trust,
            "decision":status,"sha256":file_hash,
            "explanation":"High risk files are quarantined and are not passed to recommendation processing." if risk>=60 else
            ("Review and redact sensitive information before sharing." if risk>=25 else "No high-risk pattern was detected by the demo checks.")}

@app.errorhandler(413)
def too_large(_):
    return render_template("error.html", message="File is too large. Maximum upload size is 5 MB."), 413

@app.route("/")
def index():
    return redirect(url_for("dashboard")) if session.get("uid") else redirect(url_for("login"))

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        username = normalize(request.form.get("username"))
        password = request.form.get("password","")
        if len(username)<3 or len(password)<10:
            flash("Username must be 3+ characters and password 10+ characters.")
        else:
            try:
                with db() as c:
                    c.execute("INSERT INTO users(username,password,role,created) VALUES(?,?,?,?)",
                              (username,generate_password_hash(password),"user",datetime.utcnow().isoformat()))
                flash("Account created. Please sign in.")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That username already exists.")
    return render_template("auth.html", mode="Register")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        with db() as c:
            user = c.execute("SELECT * FROM users WHERE username=?", (normalize(request.form.get("username")),)).fetchone()
        if user and check_password_hash(user["password"], request.form.get("password","")):
            session.clear(); session["uid"]=user["id"]; session["username"]=user["username"]; session["role"]=user["role"]
            audit("LOGIN","Successful login",user["id"])
            return redirect(url_for("dashboard"))
        flash("Incorrect username or password.")
    return render_template("auth.html", mode="Login")

@app.route("/logout")
@login_required
def logout():
    audit("LOGOUT","User signed out")
    session.clear()
    return redirect(url_for("login"))

@app.route("/dashboard", methods=["GET","POST"])
@login_required
def dashboard():
    result = None
    if request.method == "POST":
        f = request.files.get("resume")
        if not f or not f.filename:
            flash("Choose a PDF or DOCX resume.")
            return redirect(url_for("dashboard"))
        original = f.filename
        safe = secure_filename(original)
        ext = Path(safe).suffix.lower()
        if ext not in app.config["UPLOAD_EXTENSIONS"]:
            flash("Only PDF and DOCX files are accepted.")
            audit("UPLOAD_REJECTED", "Invalid extension")
            return redirect(url_for("dashboard"))
        rid = uuid.uuid4().hex
        temp = DATA / (rid + ext)
        f.save(temp)
        try:
            raw_hash = sha256_file(temp)
            text = extract_text(temp, ext)
            if not text.strip():
                raise ValueError("No text could be extracted. Use a text-based PDF or DOCX.")
            sec = security_report(text, raw_hash)
            # Risk-adaptive processing: high risk is quarantined; no ML/job analysis is run.
            if sec["risk_score"] >= 60:
                dest = QUARANTINE / (rid + ".enc")
                store_encrypted(temp, dest)
                status = "QUARANTINED"
                result = {"security":sec,"blocked":True}
                skills=[]; recs=[]; ml=[]
            else:
                dest = UPLOADS / (rid + ".enc")
                encryption_note = store_encrypted(temp, dest)
                skills = detect_skills(text)
                recs = recommendations(skills,text)
                ml = ml_recommend(text)
                sections = parse_sections(text)
                contact = contact_details(text)
                score = min(100, round(len(skills)*3 + (15 if "project" in text.lower() else 0) +
                                       (10 if "education" in text.lower() else 0) +
                                       (10 if "experience" in text.lower() else 0) +
                                       (5 if contact["email"]!="Not Found" else 0)))
                missing = list(dict.fromkeys(s for r in recs[:5] for s in r["missing"]))
                summary = sections["summary"] if sections["summary"]!="No clear information detected." else (
                    "Resume includes skills: " + ", ".join(skills[:8]) if skills else "No clear profile summary detected.")
                result = {"security":sec,"blocked":False,"skills":skills,"recommendations":recs,
                          "ml_recommendations":ml,"sections":sections,"contact":contact,
                          "resume_score":score,"summary":summary,"skills_to_improve":missing,
                          "encryption_note":encryption_note,"text_preview":text[:12000]}
                status = "ANALYZED"
            report = json.dumps(result, default=str)
            with db() as c:
                c.execute("""INSERT INTO resumes(id,user_id,filename,stored_path,sha256,trust,risk,status,created,report)
                             VALUES(?,?,?,?,?,?,?,?,?,?)""",
                          (rid,session["uid"],safe,str(dest),raw_hash,sec["trust_score"],sec["risk_score"],status,
                           datetime.utcnow().isoformat(),report))
            audit("RESUME_"+status, f"{safe}; risk={sec['risk_score']}; trust={sec['trust_score']}")
        except Exception as e:
            audit("UPLOAD_ANALYSIS_ERROR", str(e))
            flash("Could not analyze this file: " + str(e))
        finally:
            try: temp.unlink()
            except OSError: pass
    with db() as c:
        rows = c.execute("SELECT id,filename,trust,risk,status,created FROM resumes WHERE user_id=? ORDER BY created DESC",
                         (session["uid"],)).fetchall()
    return render_template("dashboard.html", result=result, rows=rows)

@app.route("/report/<rid>")
@login_required
def report(rid):
    with db() as c:
        row = c.execute("SELECT * FROM resumes WHERE id=? AND user_id=?", (rid,session["uid"])).fetchone()
    if not row: abort(404)
    return render_template("report.html", row=row, report=json.loads(row["report"]))

@app.route("/delete/<rid>", methods=["POST"])
@login_required
def delete_resume(rid):
    with db() as c:
        row = c.execute("SELECT * FROM resumes WHERE id=? AND user_id=?", (rid,session["uid"])).fetchone()
        if not row: abort(404)
        try: Path(row["stored_path"]).unlink(missing_ok=True)
        except Exception: pass
        c.execute("DELETE FROM resumes WHERE id=?", (rid,))
    audit("RESUME_DELETED", rid)
    flash("Resume and stored report deleted.")
    return redirect(url_for("dashboard"))

@app.route("/admin")
@login_required
@admin_required
def admin():
    with db() as c:
        stats = {
            "users":c.execute("SELECT COUNT(*) FROM users").fetchone()[0],
            "resumes":c.execute("SELECT COUNT(*) FROM resumes").fetchone()[0],
            "high":c.execute("SELECT COUNT(*) FROM resumes WHERE risk>=60").fetchone()[0],
            "medium":c.execute("SELECT COUNT(*) FROM resumes WHERE risk BETWEEN 25 AND 59").fetchone()[0],
            "low":c.execute("SELECT COUNT(*) FROM resumes WHERE risk<25").fetchone()[0],
            "pii":c.execute("SELECT COUNT(*) FROM audit WHERE event LIKE '%ANALYZED%'").fetchone()[0]
        }
        logs = c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 100").fetchall()
    return render_template("admin.html", stats=stats, logs=logs)

@app.route("/train-model", methods=["POST"])
@login_required
@admin_required
def train_model():
    outcome = train_ml()
    audit("ML_MODEL_TRAINED", outcome)
    flash("ML status: " + outcome["status"] + ". " + outcome.get("note", outcome.get("reason","")))
    return redirect(url_for("admin"))

@app.route("/verify/<rid>")
@login_required
def verify(rid):
    with db() as c:
        row = c.execute("SELECT * FROM resumes WHERE id=? AND user_id=?", (rid,session["uid"])).fetchone()
    if not row: abort(404)
    try:
        data = read_encrypted(row["stored_path"])
        actual = hashlib.sha256(data).hexdigest()
        valid = secrets.compare_digest(actual,row["sha256"])
    except Exception:
        valid = False
    audit("INTEGRITY_CHECK", f"{rid}: {valid}")
    flash("Integrity verified: file unchanged." if valid else "Integrity verification failed.")
    return redirect(url_for("report",rid=rid))
def ml_recommend(text):
    path = MODELS / "job_model.joblib"

    if SKLEARN_OK and path.exists():
        try:
            vec, clf = joblib.load(path)
            probs = clf.predict_proba(
                vec.transform([text])
            )[0]

            order = probs.argsort()[::-1][:3]

            return [
                {
                    "role": str(clf.classes_[i]),
                    "confidence": round(float(probs[i]) * 100, 2)
                }
                for i in order
            ]
        except Exception as e:
            print("ML prediction error:", e)

    return []
if __name__== "__main__":
    app.run(debug=True)
