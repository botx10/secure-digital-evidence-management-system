import os
import hashlib
import binascii
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, session, send_file, flash, abort
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

app = Flask(__name__)

# Configuration
app.config['SECRET_KEY'] = os.getenv('FLASK_SECRET_KEY', 'dev-secret-key-123')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = 'uploads'
ENCRYPTION_KEY = os.getenv('DEMS_ENCRYPTION_KEY')

# Ensure directories exist
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
os.makedirs('instance', exist_ok=True)

# Initialize Encryption
try:
    if not ENCRYPTION_KEY or len(ENCRYPTION_KEY.strip()) < 43:
        raise ValueError("Key is empty or too short")
    fernet = Fernet(ENCRYPTION_KEY.encode())
except ValueError as e:
    ENCRYPTION_KEY = Fernet.generate_key().decode()
    print(f"Warning: Invalid or missing DEMS_ENCRYPTION_KEY. Using generated key: {ENCRYPTION_KEY}")
    fernet = Fernet(ENCRYPTION_KEY.encode())

db = SQLAlchemy(app)

# --- Models ---

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(120), nullable=False)
    role = db.Column(db.String(20), nullable=False) # 'Investigator' or 'Analyst'

class Evidence(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(200), nullable=False)
    encrypted_filename = db.Column(db.String(200), nullable=False)
    file_hash = db.Column(db.String(64), nullable=False)
    uploaded_by = db.Column(db.String(80), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    is_tampered = db.Column(db.Boolean, default=False)

class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user = db.Column(db.String(80), nullable=False)
    action = db.Column(db.String(200), nullable=False)
    evidence_id = db.Column(db.Integer, nullable=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

# --- Helpers ---

def log_action(user, action, evidence_id=None):
    log = AuditLog(user=user, action=action, evidence_id=evidence_id)
    db.session.add(log)
    db.session.commit()

def calculate_hash(data):
    return hashlib.sha256(data).hexdigest()

def get_current_user():
    if 'user_id' in session:
        return User.query.get(session['user_id'])
    return None

def login_required(f):
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    decorated_function.__name__ = f.__name__
    return decorated_function

def investigator_required(f):
    def decorated_function(*args, **kwargs):
        user = get_current_user()
        if not user or user.role != 'Investigator':
            flash("Unauthorized access. Investigator role required.", "danger")
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    decorated_function.__name__ = f.__name__
    return decorated_function

def analyst_required(f):
    def decorated_function(*args, **kwargs):
        user = get_current_user()
        if not user or user.role != 'Analyst':
            flash("Unauthorized access. Analyst role required.", "danger")
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    decorated_function.__name__ = f.__name__
    return decorated_function

def admin_required(f):
    def decorated_function(*args, **kwargs):
        user = get_current_user()
        if not user or user.role != 'Admin':
            flash("Unauthorized access. Admin role required.", "danger")
            abort(403)
        return f(*args, **kwargs)
    decorated_function.__name__ = f.__name__
    return decorated_function

def investigator_or_admin_required(f):
    def decorated_function(*args, **kwargs):
        user = get_current_user()
        if not user or user.role not in ['Investigator', 'Admin']:
            flash("Unauthorized access. Investigator or Admin role required.", "danger")
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    decorated_function.__name__ = f.__name__
    return decorated_function

# --- Routes ---

@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        user = User.query.filter_by(username=username).first()
        
        if user and check_password_hash(user.password, password):
            session['user_id'] = user.id
            session['username'] = user.username
            session['role'] = user.role
            log_action(user.username, "Logged in")
            return redirect(url_for('dashboard'))
        
        flash("Invalid credentials", "danger")
    return render_template('login.html')

@app.route('/logout')
def logout():
    username = session.get('username')
    if username:
        log_action(username, "Logged out")
    session.clear()
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    evidence_count = Evidence.query.count()
    log_count = AuditLog.query.count()
    recent_logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(5).all()
    return render_template('dashboard.html', 
                           evidence_count=evidence_count, 
                           log_count=log_count, 
                           recent_logs=recent_logs)

@app.route('/evidence', methods=['GET'])
@login_required
def evidence_list():
    query = request.args.get('query')
    if query:
        evidence = Evidence.query.filter(
            (Evidence.filename.contains(query)) | (Evidence.uploaded_by.contains(query))
        ).all()
    else:
        evidence = Evidence.query.all()
    return render_template('evidence.html', evidence=evidence)

@app.route('/upload', methods=['GET', 'POST'])
@login_required
@investigator_or_admin_required
def upload_evidence():
    if request.method == 'POST':
        file = request.files.get('file')
        if file and file.filename:
            file_data = file.read()
            
            # 1. Generate SHA-256 hash of ORIGINAL content
            file_hash = calculate_hash(file_data)
            
            # 2. Encrypt content using Fernet
            encrypted_data = fernet.encrypt(file_data)
            
            # 3. Save encrypted binary file
            # Use timestamp to avoid collisions
            timestamp_str = datetime.now().strftime("%Y%m%d%H%M%S")
            safe_filename = binascii.hexlify(os.urandom(8)).decode() + "_" + file.filename
            encrypted_filename = f"{timestamp_str}_{safe_filename}.enc"
            file_path = os.path.join(app.config['UPLOAD_FOLDER'], encrypted_filename)
            
            with open(file_path, 'wb') as f:
                f.write(encrypted_data)
            
            # 4. Store metadata in SQLite
            new_evidence = Evidence(
                filename=file.filename,
                encrypted_filename=encrypted_filename,
                file_hash=file_hash,
                uploaded_by=session['username']
            )
            db.session.add(new_evidence)
            db.session.commit()
            
            log_action(session['username'], f"Uploaded evidence: {file.filename}", new_evidence.id)
            flash("Evidence uploaded and encrypted successfully.", "success")
            return redirect(url_for('evidence_list'))
            
    return render_template('upload.html')

@app.route('/view/<int:evidence_id>')
@login_required
def view_evidence(evidence_id):
    evidence = Evidence.query.get_or_404(evidence_id)
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], evidence.encrypted_filename)
    
    try:
        with open(file_path, 'rb') as f:
            encrypted_data = f.read()
        
        # Decrypt content temporarily
        decrypted_data = fernet.decrypt(encrypted_data)
        
        log_action(session['username'], f"Viewed evidence: {evidence.filename}", evidence.id)
        
        # Display as text if possible, or binary preview
        try:
            content = decrypted_data.decode('utf-8')
            return render_template('view.html', evidence=evidence, content=content, is_text=True)
        except UnicodeDecodeError:
            # For non-text files, maybe show metadata or hex dump
            hex_data = binascii.hexlify(decrypted_data[:1000]).decode('utf-8')
            return render_template('view.html', evidence=evidence, content=hex_data, is_text=False)
            
    except Exception as e:
        flash(f"Error decrypting file: {str(e)}. Evidence might be corrupted.", "danger")
        return redirect(url_for('evidence_list'))

@app.route('/verify/<int:evidence_id>')
@login_required
def verify_evidence(evidence_id):
    evidence = Evidence.query.get_or_404(evidence_id)
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], evidence.encrypted_filename)
    
    try:
        with open(file_path, 'rb') as f:
            encrypted_data = f.read()
        
        # 1. Decrypt content
        decrypted_data = fernet.decrypt(encrypted_data)
        
        # 2. Recalculate SHA-256 hash
        current_hash = calculate_hash(decrypted_data)
        
        # 3. Compare with original hash
        if current_hash == evidence.file_hash:
            evidence.is_tampered = False
            status = "SAFE"
            flash(f"Verification successful: Integrity confirmed for {evidence.filename}", "success")
        else:
            evidence.is_tampered = True
            status = "TAMPERED"
            flash(f"ALERT: Integrity check failed! {evidence.filename} appears to be TAMPERED.", "danger")
        
        db.session.commit()
        log_action(session['username'], f"Verified evidence: {evidence.filename} - Status: {status}", evidence.id)
        
    except Exception as e:
        evidence.is_tampered = True
        db.session.commit()
        log_action(session['username'], f"Verification error: {evidence.filename} - Error: {str(e)}", evidence.id)
        flash(f"Verification failed: {str(e)}. Marking as potentially tampered.", "danger")
        
    return redirect(url_for('evidence_list'))

@app.route('/download/<int:evidence_id>')
@login_required
@investigator_or_admin_required
def download_evidence(evidence_id):
    evidence = Evidence.query.get_or_404(evidence_id)
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], evidence.encrypted_filename)
    
    try:
        with open(file_path, 'rb') as f:
            encrypted_data = f.read()
        
        # Decrypt temporarily
        decrypted_data = fernet.decrypt(encrypted_data)
        
        # Create a temporary file or use memory buffer
        from io import BytesIO
        mem = BytesIO(decrypted_data)
        
        log_action(session['username'], f"Downloaded evidence: {evidence.filename}", evidence.id)
        
        return send_file(
            mem,
            as_attachment=True,
            download_name=evidence.filename
        )
        
    except Exception as e:
        flash(f"Download failed: {str(e)}", "danger")
        return redirect(url_for('evidence_list'))

@app.route('/delete/<int:evidence_id>', methods=['POST'])
@login_required
@admin_required
def delete_evidence(evidence_id):
    evidence = Evidence.query.get_or_404(evidence_id)
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], evidence.encrypted_filename)
    
    # Delete file from disk
    if os.path.exists(file_path):
        os.remove(file_path)
    
    filename = evidence.filename
    db.session.delete(evidence)
    db.session.commit()
    
    log_action(session['username'], f"Purged Evidence: {filename}")
    flash(f"Evidence {filename} has been purged from the system.", "success")
    return redirect(url_for('evidence_list'))

@app.route('/logs')
@login_required
def view_logs():
    logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).all()
    return render_template('logs.html', logs=logs)

if __name__ == '__main__':
    with app.app_context():
        # Create all tables if they don't exist
        db.create_all()
        
        # Check if database has users
        user_count = User.query.count()
        if user_count == 0:
            print("\n" + "="*70)
            print("⚠️  WARNING: Database has no users!")
            print("="*70)
            print("\nPlease run the seeding script to initialize the database:")
            print("  python seed.py\n")
            print("This will create the following default accounts:")
            print("  - admin_sys (Admin)")
            print("  - investigator (Investigator)")
            print("  - analyst (Analyst)\n")
            print("="*70 + "\n")
            
    app.run(host='0.0.0.0', port=3000, debug=True)
