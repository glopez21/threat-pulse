"""
================================================================================
AUTHENTICATION MODULE
================================================================================
Contains all authentication and authorization functions.
================================================================================
"""

import hashlib
from functools import wraps
from flask import session, jsonify
from config import USERS

# =============================================================================
# PASSWORD HELPERS
# =============================================================================

def hash_password(password):
    """
    Hash a password using SHA256.
    
    Note: In production, use bcrypt or argon2 instead!
    """
    return hashlib.sha256(password.encode()).hexdigest()


def verify_password(password, password_hash):
    """
    Verify a password against its hash.
    """
    return hash_password(password) == password_hash

# =============================================================================
# USER SESSION MANAGEMENT
# =============================================================================

def get_current_user():
    """
    Get the currently logged-in user from session.
    """
    return session.get('user')


def get_user_role():
    """
    Get the role of the currently logged-in user.
    """
    return session.get('role')


def login_user(username):
    """
    Set session variables for a logged-in user.
    """
    user_data = USERS.get(username)
    if user_data:
        session['user'] = username
        session['role'] = user_data['role']


def logout_user():
    """
    Clear session for logged-out user.
    """
    session.clear()

# =============================================================================
# AUTHENTICATION DECORATORS
# =============================================================================

def require_auth(f):
    """
    Decorator to require authentication for a route.
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not get_current_user():
            return jsonify({'error': 'Authentication required'}), 401
        return f(*args, **kwargs)
    return decorated_function


def require_role(role):
    """
    Decorator to require specific role for a route.
    
    Usage:
        @require_role('admin')
        def admin_only_route():
            ...
    """
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            user = get_current_user()
            if not user:
                return jsonify({'error': 'Authentication required'}), 401
            
            user_data = USERS.get(user)
            if not user_data:
                return jsonify({'error': 'User not found'}), 403
            
            # Check if user has required role
            if user_data['role'] not in ['admin', role]:
                return jsonify({'error': 'Insufficient permissions'}), 403
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator


# =============================================================================
# LOGIN LOGIC
# =============================================================================

def authenticate_user(username, password):
    """
    Authenticate a user with username and password.
    
    Returns:
        dict: User info if successful, None if failed
    """
    user_data = USERS.get(username)
    if not user_data:
        return None
    
    if not verify_password(password, user_data['password_hash']):
        return None
    
    return {
        'username': username,
        'role': user_data['role'],
        'email': user_data['email']
    }
