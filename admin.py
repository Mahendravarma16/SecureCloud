from flask import Blueprint, render_template
from flask_login import login_required, current_user
from permissions import role_required
from models import db, ActivityLog, User, File, Role

admin_bp = Blueprint('admin', __name__, url_prefix='/admin')

@admin_bp.route('/dashboard')
@login_required
@role_required('Admin')
def dashboard():
    """
    Security Operations Center (SOC) Dashboard for the Admin.
    Displays critical alerts, system statistics, and all activity logs.
    """
    # 1. Gather System Statistics
    total_users = User.query.count()
    total_files = File.query.count()
    
    # 2. Fetch Security Logs (Ordered by newest first)
    logs = ActivityLog.query.order_by(ActivityLog.timestamp.desc()).limit(100).all()
    
    # 3. Identify High-Risk Alerts (Phase 11: Alert System)
    high_risk_actions = ['brute_force_detected', 'unauthorized_file_access', 'unauthorized_role_access']
    alerts = ActivityLog.query.filter(ActivityLog.action.in_(high_risk_actions))\
                              .order_by(ActivityLog.timestamp.desc()).limit(15).all()
    
    # 4. Fetch Users for Management Overview
    users = User.query.all()
    
    return render_template('admin_dashboard.html', 
                           logs=logs, 
                           alerts=alerts, 
                           users=users, 
                           total_users=total_users, 
                           total_files=total_files)
