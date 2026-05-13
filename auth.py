import bcrypt
from flask import Blueprint, render_template, redirect, url_for, request, flash
from flask_login import login_user, logout_user, login_required, current_user
from models import db, User, Role

auth = Blueprint('auth', __name__)

@auth.route('/register', methods=['GET', 'POST'])
def register():
    # If user is already logged in, redirect to dashboard
    if current_user.is_authenticated:
        return redirect(url_for('index'))

    if request.method == 'POST':
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')
        
        # Check if user already exists
        user = User.query.filter_by(username=username).first()
        if user:
            flash('Username already exists. Please choose a different one.')
            return redirect(url_for('auth.register'))
            
        # --- SECURE PASSWORD HASHING ---
        # Generate salt and hash the password. Decode to store as string in DB.
        salt = bcrypt.gensalt()
        hashed_password = bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')
        
        # Ensure 'User' role exists for default assignment
        role = Role.query.filter_by(name='User').first()
        if not role:
            role = Role(name='User')
            db.session.add(role)
            db.session.commit()
            
        # Create new user record
        new_user = User(username=username, email=email, password_hash=hashed_password, role_id=role.id)
        db.session.add(new_user)
        db.session.commit()
        
        flash('Registration successful! You can now log in.')
        return redirect(url_for('auth.login'))
        
    return render_template('register.html')

@auth.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))

    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        from alerts import log_activity, check_suspicious_logins
        
        # Phase 10: Anomaly Detection - Check for Brute Force
        if check_suspicious_logins(request.remote_addr):
            flash('SECURITY ALERT: Too many failed login attempts from your IP. Please try again in 15 minutes.', 'danger')
            return render_template('login.html')
        
        # Find user by username
        user = User.query.filter_by(username=username).first()
        
        # Verify Password using bcrypt
        if user and bcrypt.checkpw(password.encode('utf-8'), user.password_hash.encode('utf-8')):
            # Password matches, log them in
            login_user(user)
            log_activity('successful_login', user.id)
            return redirect(url_for('upload.dashboard')) # Changed from index to dashboard
        else:
            # Failed login!
            log_activity('failed_login', user.id if user else None)
            flash('Invalid username or password. Please try again.')
            
    return render_template('login.html')

@auth.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('index'))
