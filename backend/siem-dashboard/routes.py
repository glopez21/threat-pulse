"""
================================================================================
ROUTES MODULE
================================================================================
Contains all Flask route handlers.
================================================================================
"""

import json
from datetime import datetime
from flask import request, jsonify, render_template

from auth import (
    get_current_user, login_user, logout_user,
    authenticate_user, require_auth, require_role
)
from database import (
    insert_log, insert_logs_batch, get_logs, get_log_by_id,
    get_alerts, get_alert_by_id, acknowledge_alert, get_stats
)
from threats import check_threats, get_all_threat_patterns
from alerts import (
    create_alert, 
    update_email_config, get_email_config,
    update_slack_config, get_slack_config
)

# =============================================================================
# PAGE ROUTES
# =============================================================================

def register_routes(app):
    """Register all routes with the Flask app."""
    
    @app.route('/')
    def index():
        """Main dashboard page."""
        return render_template('index.html')
    
    # -------------------------------------------------------------------------
    # Authentication Routes
    # -------------------------------------------------------------------------
    
    @app.route('/api/login', methods=['POST'])
    def login():
        """User login endpoint."""
        data = request.get_json()
        username = data.get('username')
        password = data.get('password')
        
        if not username or not password:
            return jsonify({'error': 'Username and password required'}), 400
        
        user = authenticate_user(username, password)
        if not user:
            return jsonify({'error': 'Invalid credentials'}), 401
        
        login_user(username)
        
        return jsonify({
            'success': True,
            'user': username,
            'role': user['role']
        })
    
    
    @app.route('/api/logout', methods=['POST'])
    def logout():
        """User logout endpoint."""
        logout_user()
        return jsonify({'success': True})
    
    
    @app.route('/api/check-auth', methods=['GET'])
    def check_auth():
        """Check if user is authenticated."""
        user = get_current_user()
        if user:
            return jsonify({
                'authenticated': True,
                'user': user,
                'role': get_current_user()  # Note: session has role too
            })
        return jsonify({'authenticated': False})
    
    # -------------------------------------------------------------------------
    # Log Ingestion Routes
    # -------------------------------------------------------------------------
    
    @app.route('/api/logs', methods=['POST'])
    def ingest_log():
        """Ingest a single log entry."""
        data = request.get_json()
        if not data:
            return jsonify({'error': 'No data provided'}), 400
    
        # Extract fields with defaults
        timestamp = data.get('timestamp', datetime.now().isoformat())
        source = data.get('source', 'unknown')
        level = data.get('level', 'info')
        message = data.get('message', '')
        source_ip = data.get('source_ip', 'unknown')
        user_agent = data.get('user_agent', '')
        raw_data = json.dumps(data)
    
        # Insert log
        log_id = insert_log(timestamp, source, level, message, raw_data, source_ip, user_agent)
    
        # Check for threats
        threats = check_threats(message)
        
        # Create alerts for each detected threat
        for threat in threats:
            log_entry_with_id = {
                'timestamp': timestamp,
                'source': source,
                'source_ip': source_ip,
                'message': message,
                'log_id': log_id
            }
            create_alert(log_entry_with_id, threat)
    
        return jsonify({'id': log_id, 'threats_detected': len(threats)}), 201
    
    
    @app.route('/api/logs', methods=['GET'])
    def list_logs():
        """Query logs with optional filters."""
        level = request.args.get('level')
        source = request.args.get('source')
        limit = request.args.get('limit', 100, type=int)
        offset = request.args.get('offset', 0, type=int)
        
        logs = get_logs(level, source, limit, offset)
        return jsonify(logs)
    
    
    @app.route('/api/logs/<int:log_id>', methods=['GET'])
    def get_log(log_id):
        """Get a specific log entry by ID."""
        log = get_log_by_id(log_id)
        if log:
            return jsonify(log)
        return jsonify({'error': 'Log not found'}), 404
    
    
    @app.route('/api/logs/batch', methods=['POST'])
    def batch_ingest():
        """Batch ingest multiple log entries."""
        data = request.get_json()
        if not isinstance(data, list):
            return jsonify({'error': 'Expected list of logs'}), 400
    
        inserted = 0
        alert_count = 0
        
        for entry in data:
            timestamp = entry.get('timestamp', datetime.now().isoformat())
            source = entry.get('source', 'unknown')
            level = entry.get('level', 'info')
            message = entry.get('message', '')
            source_ip = entry.get('source_ip', 'unknown')
            user_agent = entry.get('user_agent', '')
            raw_data = json.dumps(entry)
    
            # Insert log
            log_id = insert_log(timestamp, source, level, message, raw_data, source_ip, user_agent)
            
            # Check for threats
            threats = check_threats(message)
            for threat in threats:
                create_alert({
                    'timestamp': timestamp,
                    'source': source,
                    'source_ip': source_ip,
                    'message': message,
                    'log_id': log_id
                }, threat)
                alert_count += 1
            
            inserted += 1
    
        return jsonify({'inserted': inserted, 'alerts_generated': alert_count}), 201
    
    # -------------------------------------------------------------------------
    # Alert Routes
    # -------------------------------------------------------------------------
    
    @app.route('/api/alerts', methods=['GET'])
    def list_alerts():
        """Get alerts with optional filters."""
        severity = request.args.get('severity')
        acknowledged = request.args.get('acknowledged')
        limit = request.args.get('limit', 50, type=int)
        
        ack = None
        if acknowledged is not None:
            ack = acknowledged.lower() == 'true'
        
        alerts = get_alerts(severity, ack, limit)
        return jsonify(alerts)
    
    
    @app.route('/api/alerts/<int:alert_id>/acknowledge', methods=['POST'])
    @require_auth
    def acknowledge_alert_route(alert_id):
        """Acknowledge an alert."""
        user = get_current_user()
        
        if acknowledge_alert(alert_id, user):
            return jsonify({'success': True})
        return jsonify({'error': 'Alert not found'}), 404
    
    
    @app.route('/api/alerts/<int:alert_id>', methods=['GET'])
    def get_alert(alert_id):
        """Get a specific alert with associated log data."""
        alert = get_alert_by_id(alert_id)
        if alert:
            return jsonify(alert)
        return jsonify({'error': 'Alert not found'}), 404
    
    # -------------------------------------------------------------------------
    # Statistics Routes
    # -------------------------------------------------------------------------
    
    @app.route('/api/stats', methods=['GET'])
    def stats():
        """Get dashboard statistics."""
        return jsonify(get_stats())
    
    # -------------------------------------------------------------------------
    # Configuration Routes
    # -------------------------------------------------------------------------
    
    @app.route('/api/config/email', methods=['POST'])
    @require_role('admin')
    def configure_email():
        """Configure email alerting settings."""
        data = request.get_json()
        update_email_config(data)
        return jsonify({'success': True, 'message': 'Email configuration updated'})
    
    
    @app.route('/api/config/email', methods=['GET'])
    @require_role('admin')
    def get_email_config_route():
        """Get current email configuration."""
        return jsonify(get_email_config())
    
    
    @app.route('/api/config/slack', methods=['POST'])
    @require_role('admin')
    def configure_slack():
        """Configure Slack alerting settings."""
        data = request.get_json()
        update_slack_config(data)
        return jsonify({'success': True, 'message': 'Slack configuration updated'})
    
    
    @app.route('/api/config/slack', methods=['GET'])
    @require_role('admin')
    def get_slack_config_route():
        """Get current Slack configuration."""
        return jsonify(get_slack_config())
    
    
    @app.route('/api/threats', methods=['GET'])
    def threats():
        """Get list of all threat detection patterns."""
        return jsonify(get_all_threat_patterns())
