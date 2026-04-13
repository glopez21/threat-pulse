#!/usr/bin/env python3
"""
================================================================================
SIEM DASHBOARD - MAIN ENTRY POINT
================================================================================
Security Information and Event Management System

This is the main entry point that initializes and runs the SIEM dashboard.
It imports and coordinates all the separate modules.

MODULES:
- config.py: Configuration settings, threat patterns, user accounts
- database.py: Database operations (CRUD for logs, alerts)
- auth.py: Authentication and authorization
- threats.py: Threat detection patterns matching
- alerts.py: Alert creation and notification sending
- routes.py: Flask route handlers
- main.py: This file - application setup and WebSocket handling

USAGE:
    python main.py

================================================================================
"""

from flask import Flask
from flask_socketio import SocketIO

from config import SECRET_KEY, API_TOKENS
from database import init_db
from routes import register_routes

# =============================================================================
# APPLICATION SETUP
# =============================================================================

# Create Flask application
app = Flask(__name__)
app.secret_key = SECRET_KEY

# Initialize WebSocket for real-time updates
socketio = SocketIO(app, cors_allowed_origins="*")

# Register all routes
register_routes(app)

# =============================================================================
# WEBSOCKET EVENTS
# =============================================================================

@socketio.on('connect')
def handle_connect():
    """Handle WebSocket client connection."""
    print(f"[*] Client connected")
    socketio.emit('connected', {'status': 'connected'})


@socketio.on('disconnect')
def handle_disconnect():
    """Handle WebSocket client disconnection."""
    print(f"[*] Client disconnected")


@socketio.on('subscribe')
def handle_subscribe(data):
    """Handle subscription to specific alert types."""
    alert_types = data.get('types', [])
    print(f"[*] Client subscribed to: {alert_types}")


# =============================================================================
# MAIN ENTRY POINT
# =============================================================================

if __name__ == '__main__':
    # Initialize database
    init_db()
    
    print("\n" + "="*60)
    print("SIEM Dashboard Started")
    print("="*60)
    print("\nDefault login credentials:")
    print("  Admin:   admin / admin123")
    print("  Analyst: analyst / analyst123")
    print("  Readonly: readonly / readonly123")
    print("\nAPI Token (for Docker collector):")
    print(f"  {API_TOKENS['docker-collector']}")
    print("\nOpen http://localhost:5000 in your browser")
    print("="*60 + "\n")
    
    # Run with WebSocket support
    socketio.run(app, debug=True, port=5000, allow_unsafe_werkzeug=True)
