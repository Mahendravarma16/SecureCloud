from functools import wraps
from flask import abort, flash, redirect, url_for
from flask_login import current_user

def role_required(*required_roles):
    """
    Custom decorator to enforce Role-Based Access Control (RBAC).
    Usage: @role_required('Admin', 'User')
    """
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            # 1. Authentication Check: Ensure user is logged in
            if not current_user.is_authenticated:
                flash("Please log in to access this page.", "warning")
                return redirect(url_for('auth.login'))
            
            # 2. Authorization Check: Ensure user's role is in the allowed list
            if current_user.role.name not in required_roles:
                # Phase 10: Log unauthorized role access attempt
                from alerts import log_activity
                log_activity('unauthorized_role_access', current_user.id)
                
                # HTTP 403 Forbidden
                abort(403) 
                
            return f(*args, **kwargs)
        return decorated_function
    return decorator
