#!/usr/bin/env python
"""
DEMS Database Seeding Script
Safely initializes the SQLite database with default users and proper RBAC roles.
"""

import os
import sys
from datetime import datetime
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Initialize Flask app (same config as app.py)
app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('FLASK_SECRET_KEY', 'dev-secret-key-123')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = 'uploads'

# Initialize database
db = SQLAlchemy(app)

# --- Models (must match app.py exactly) ---

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(120), nullable=False)
    role = db.Column(db.String(20), nullable=False)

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

# --- Default Users ---

DEFAULT_USERS = [
    {
        'username': 'admin_sys',
        'password': 'admin123',
        'role': 'Admin'
    },
    {
        'username': 'investigator',
        'password': 'inv123',
        'role': 'Investigator'
    },
    {
        'username': 'analyst',
        'password': 'analyst123',
        'role': 'Analyst'
    }
]

# --- Seeding Functions ---

def remove_old_users():
    """Remove old default users from previous version."""
    old_usernames = ['admin_inv', 'staff_ana']
    removed_count = 0
    
    for username in old_usernames:
        user = User.query.filter_by(username=username).first()
        if user:
            db.session.delete(user)
            removed_count += 1
            print(f"  ✓ Removed old user: {username}")
    
    if removed_count > 0:
        db.session.commit()
        print(f"✓ Successfully removed {removed_count} old user(s)\n")
    
    return removed_count

def create_users():
    """Create new default users with proper roles."""
    created_count = 0
    skipped_count = 0
    
    for user_data in DEFAULT_USERS:
        username = user_data['username']
        password = user_data['password']
        role = user_data['role']
        
        # Check if user already exists
        existing_user = User.query.filter_by(username=username).first()
        
        if existing_user:
            print(f"  ⊘ Skipped (already exists): {username} ({role})")
            skipped_count += 1
            continue
        
        # Create new user with hashed password
        hashed_password = generate_password_hash(password)
        new_user = User(
            username=username,
            password=hashed_password,
            role=role
        )
        
        db.session.add(new_user)
        created_count += 1
        print(f"  ✓ Created user: {username} ({role})")
    
    # Commit all new users at once
    if created_count > 0:
        db.session.commit()
        print(f"\n✓ Successfully created {created_count} new user(s)")
    
    if skipped_count > 0:
        print(f"⊘ Skipped {skipped_count} existing user(s)")
    
    return created_count, skipped_count

def verify_users():
    """Verify all users were created/updated correctly."""
    print("\n" + "="*70)
    print("VERIFICATION: Seeded Users in Database")
    print("="*70 + "\n")
    
    users = User.query.all()
    
    if not users:
        print("✗ ERROR: No users found in database!")
        return False
    
    print(f"Total users in database: {len(users)}\n")
    
    expected_roles = {
        'admin_sys': 'Admin',
        'investigator': 'Investigator',
        'analyst': 'Analyst'
    }
    
    all_correct = True
    
    for user in users:
        if user.username in expected_roles:
            expected_role = expected_roles[user.username]
            status = "✓" if user.role == expected_role else "✗"
            print(f"{status} {user.username:20} | Role: {user.role:15} | Password Hash: {'Set' if user.password else 'ERROR'}")
            
            if user.role != expected_role:
                all_correct = False
                print(f"   ERROR: Expected role '{expected_role}', got '{user.role}'")
        else:
            print(f"⊘ {user.username:20} | Role: {user.role:15} | (Legacy or custom user)")
    
    print()
    
    if all_correct and len(users) >= 3:
        print("✓ Verification PASSED: All required users created with correct roles\n")
        return True
    else:
        print("✗ Verification FAILED: Check user configuration\n")
        return False

def print_usage_info():
    """Print instructions for using the new users."""
    print("="*70)
    print("TEST ACCOUNT CREDENTIALS")
    print("="*70 + "\n")
    
    print("Admin Account (Full System Access):")
    print("  Username: admin_sys")
    print("  Password: admin123")
    print("  Role:     Admin")
    print("  Access:   Upload, Download, Verify, Purge Evidence + All Controls\n")
    
    print("Investigator Account (Upload & Download):")
    print("  Username: investigator")
    print("  Password: inv123")
    print("  Role:     Investigator")
    print("  Access:   Upload, Download, Verify Evidence (No Purge)\n")
    
    print("Analyst Account (View Only):")
    print("  Username: analyst")
    print("  Password: analyst123")
    print("  Role:     Analyst")
    print("  Access:   View, Verify Evidence (No Upload/Download/Purge)\n")

def main():
    """Main seeding function."""
    print("\n" + "="*70)
    print("DEMS Database Seeding Script")
    print("Initializing SQLite Database with Default Users and RBAC Roles")
    print("="*70 + "\n")
    
    try:
        # Step 1: Create application context
        print("Step 1: Creating Flask application context...")
        with app.app_context():
            print("✓ Application context created\n")
            
            # Step 2: Create all tables
            print("Step 2: Creating database tables...")
            db.create_all()
            print("✓ All tables created/verified\n")
            
            # Step 3: Remove old users
            print("Step 3: Removing old default users (if any)...")
            remove_old_users()
            
            # Step 4: Create new users
            print("Step 4: Creating new default users with RBAC roles...")
            created, skipped = create_users()
            
            # Step 5: Verify all users
            print("\nStep 5: Verifying seeded users...")
            success = verify_users()
            
            if not success:
                print("✗ Seeding verification failed!")
                sys.exit(1)
            
            # Step 6: Print usage information
            print_usage_info()
            
            print("="*70)
            print("✓ DATABASE SEEDING COMPLETED SUCCESSFULLY")
            print("="*70 + "\n")
            
            print("Next Steps:")
            print("1. Start the application: python app.py")
            print("2. Access the system: http://localhost:3000")
            print("3. Login with one of the credentials above")
            print("4. Test RBAC features with different roles\n")
            
            return 0

    except Exception as e:
        print(f"\n✗ ERROR during seeding: {str(e)}")
        print(f"   Type: {type(e).__name__}")
        import traceback
        traceback.print_exc()
        return 1

if __name__ == '__main__':
    exit_code = main()
    sys.exit(exit_code)
