from models import db, ActivityLog
from flask import request
from datetime import datetime, timedelta
import logging
import os

# --- Phase 11: Log File Management Setup ---
log_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'logs')
if not os.path.exists(log_dir):
    os.makedirs(log_dir)

# Create a custom logger for security alerts
security_logger = logging.getLogger('security_alerts')
security_logger.setLevel(logging.WARNING)

# Save logs to a physical file
file_handler = logging.FileHandler(os.path.join(log_dir, 'security_alerts.log'))
formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
file_handler.setFormatter(formatter)
security_logger.addHandler(file_handler)

def send_notification(alert_type, details):
    """
    Phase 11: Notification System Logic
    This function acts as the trigger for external alerts (Email, SMS, Slack).
    For now, it writes high-risk alerts to a secure physical log file.
    """
    alert_message = f"CRITICAL ALERT: {alert_type.upper()} | DETAILS: {details}"
    
    # 1. Write to physical log file on the hard drive
    security_logger.warning(alert_message)
    
    # 2. Future integration placeholder:
    # send_email(to="admin@securecloud.com", subject=alert_type, body=alert_message)

def log_activity(action, user_id=None):
    """Utility function to log security events to the database."""
    # In a local environment, this might just be 127.0.0.1
    ip_address = request.remote_addr 
    
    log = ActivityLog(user_id=user_id, action=action, ip_address=ip_address)
    db.session.add(log)
    db.session.commit()
    
    # Phase 11: Trigger notifications for high-risk actions
    high_risk_actions = ['brute_force_detected', 'unauthorized_file_access', 'unauthorized_role_access']
    if action in high_risk_actions:
        send_notification(action, f"IP Address: {ip_address}, User ID: {user_id}")

def check_suspicious_logins(ip_address):
    """
    Anomaly Detection: Simple Rule-Based Security Monitoring.
    Checks if the given IP address has 5 or more failed login attempts in the last 15 minutes.
    """
    time_limit = datetime.utcnow() - timedelta(minutes=15)
    
    failed_attempts = ActivityLog.query.filter(
        ActivityLog.ip_address == ip_address,
        ActivityLog.action == 'failed_login',
        ActivityLog.timestamp >= time_limit
    ).count()
    
    if failed_attempts >= 5:
        # Flag as suspicious brute-force attack
        # We also log this higher-level anomaly
        log_activity('brute_force_detected')
        return True
    return False
