import os
import uuid
from werkzeug.utils import secure_filename
from flask import Blueprint, render_template, request, flash, redirect, url_for, current_app, send_from_directory
from flask_login import login_required, current_user
from models import db, File, User, FileAccess
from permissions import role_required

upload_bp = Blueprint('upload', __name__)

# Security: Only allow specific safe file types
ALLOWED_EXTENSIONS = {'txt', 'pdf', 'png', 'jpg', 'jpeg', 'docx', 'csv'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@upload_bp.route('/dashboard', methods=['GET'])
@login_required
@role_required('Admin', 'User')
def dashboard():
    # Fetch only the files owned by the currently logged-in user
    owned_files = File.query.filter_by(owner_id=current_user.id).all()
    
    # Phase 9: Fetch files shared WITH this user (Dual Access Control)
    shared_files = File.query.join(FileAccess).filter(FileAccess.user_id == current_user.id).all()
    
    return render_template('dashboard.html', files=owned_files, shared_files=shared_files)

@upload_bp.route('/upload', methods=['POST'])
@login_required
@role_required('Admin', 'User')
def upload_file():
    # 1. Check if the post request has the file part
    if 'file' not in request.files:
        flash('No file detected.', 'danger')
        return redirect(url_for('upload.dashboard'))
        
    file = request.files['file']
    
    # 2. Check if user submitted an empty form
    if file.filename == '':
        flash('No file selected.', 'danger')
        return redirect(url_for('upload.dashboard'))
        
    # 3. Validate file extension
    if file and allowed_file(file.filename):
        # SECURE FILENAME: Strips out directory traversal characters like "../../"
        original_filename = secure_filename(file.filename)
        
        # Read the file to get its size
        file_data = file.read()
        file_size = len(file_data)
        
        # Check size (e.g., limit to 16MB via current_app.config['MAX_CONTENT_LENGTH'])
        # Flask handles MAX_CONTENT_LENGTH automatically, but we also save the size to DB.
        
        # Phase 8: ENCRYPT the data before saving
        from encryption import encrypt_file_data
        encrypted_data = encrypt_file_data(file_data)
        
        # Generate a unique name for storage (with .enc extension to denote encrypted file)
        unique_storage_name = str(uuid.uuid4()) + ".enc"
        
        # Save ENCRYPTED file to the 'encrypted_files' folder
        save_path = os.path.join(current_app.config['ENCRYPTED_FOLDER'], unique_storage_name)
        with open(save_path, 'wb') as f:
            f.write(encrypted_data)
            
        # 4. Save Metadata to the Database
        new_file = File(
            filename=original_filename,
            encrypted_name=unique_storage_name, 
            owner_id=current_user.id,
            file_size=file_size
        )
        db.session.add(new_file)
        db.session.commit()
        
        flash(f'File "{original_filename}" successfully uploaded!', 'success')
        return redirect(url_for('upload.dashboard'))
    else:
        flash('Security Alert: File type not allowed!', 'danger')
        return redirect(url_for('upload.dashboard'))

@upload_bp.route('/download/<int:file_id>')
@login_required
def download_file(file_id):
    from flask import send_file
    import io
    from encryption import decrypt_file_data
    
    file_record = File.query.get_or_404(file_id)
    
    # Phase 9: DUAL ACCESS CONTROL CHECK
    # 1. Are you the owner?
    is_owner = (file_record.owner_id == current_user.id)
    # 2. Are you an Admin? (Override permission)
    is_admin = (current_user.role.name == 'Admin')
    # 3. Has the file been explicitly shared with you?
    has_shared_access = FileAccess.query.filter_by(file_id=file_id, user_id=current_user.id).first() is not None
    
    if not (is_owner or is_admin or has_shared_access):
        # Phase 10: Log this security anomaly
        from alerts import log_activity
        log_activity('unauthorized_file_access', current_user.id)
        
        flash('Security Alert: Unauthorized Access Attempt logged. You do not have permission to view this file.', 'danger')
        return redirect(url_for('upload.dashboard'))
        
    file_path = os.path.join(current_app.config['ENCRYPTED_FOLDER'], file_record.encrypted_name)
    
    if not os.path.exists(file_path):
        flash('File not found on server.', 'danger')
        return redirect(url_for('upload.dashboard'))
        
    # Phase 8: Decrypt the file
    with open(file_path, 'rb') as f:
        encrypted_data = f.read()
        
    try:
        decrypted_data = decrypt_file_data(encrypted_data)
    except Exception as e:
        flash('Security Error: Failed to decrypt file. The key might be invalid.', 'danger')
        return redirect(url_for('upload.dashboard'))
        
    # Send the decrypted bytes back to the user
    return send_file(
        io.BytesIO(decrypted_data),
        download_name=file_record.filename,
        as_attachment=True
    )

@upload_bp.route('/delete/<int:file_id>', methods=['POST'])
@login_required
def delete_file(file_id):
    file_record = File.query.get_or_404(file_id)
    
    if file_record.owner_id != current_user.id and current_user.role.name != 'Admin':
        flash('Permission denied.', 'danger')
        return redirect(url_for('upload.dashboard'))
        
    # Delete physical file from disk (Update for Phase 8: ENCRYPTED_FOLDER)
    file_path = os.path.join(current_app.config['ENCRYPTED_FOLDER'], file_record.encrypted_name)
    if os.path.exists(file_path):
        os.remove(file_path)
        
    # Delete from database
    db.session.delete(file_record)
    db.session.commit()
    
    flash('File deleted successfully.', 'success')
    return redirect(url_for('upload.dashboard'))

@upload_bp.route('/share/<int:file_id>', methods=['POST'])
@login_required
def share_file(file_id):
    file_record = File.query.get_or_404(file_id)
    
    # Only owner or Admin can share
    if file_record.owner_id != current_user.id and current_user.role.name != 'Admin':
        flash('Permission denied. You cannot share this file.', 'danger')
        return redirect(url_for('upload.dashboard'))
        
    share_username = request.form.get('share_username')
    target_user = User.query.filter_by(username=share_username).first()
    
    if not target_user:
        flash(f'User "{share_username}" not found.', 'danger')
        return redirect(url_for('upload.dashboard'))
        
    if target_user.id == file_record.owner_id:
        flash('You cannot share a file with yourself.', 'warning')
        return redirect(url_for('upload.dashboard'))
        
    # Check if already shared
    existing_access = FileAccess.query.filter_by(file_id=file_id, user_id=target_user.id).first()
    if existing_access:
        flash(f'File is already shared with {share_username}.', 'info')
    else:
        new_access = FileAccess(file_id=file_id, user_id=target_user.id, access_level='read')
        db.session.add(new_access)
        db.session.commit()
        flash(f'File successfully shared with {share_username}!', 'success')
        
    return redirect(url_for('upload.dashboard'))
