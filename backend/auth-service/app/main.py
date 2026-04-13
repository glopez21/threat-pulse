"""
Authentication Service
======================

This FastAPI service handles all authentication and authorization for the ThreatPulse platform.

Key Features:
- JWT-based authentication
- Password hashing with bcrypt
- OAuth2 password flow for standard auth
- Role-based access control (admin, analyst, viewer)
- User registration endpoint
- Prometheus metrics for monitoring

Authentication Flow:
1. User submits credentials to /api/auth/login
2. Server validates credentials and issues JWT token
3. Client includes token in Authorization header for subsequent requests
4. Protected endpoints validate token using get_current_user dependency

Security Considerations:
- Passwords are hashed with bcrypt (computationally expensive, prevents brute force)
- JWT tokens have expiration (configurable, default 24 hours)
- Secret key should be set via environment variable in production
- CORS is configured for development (should be restricted in production)

Environment Variables:
- JWT_SECRET: Secret key for JWT signing (default: insecure development key)
- JWT_EXPIRATION: Token lifetime in hours (default: 24)

Dependencies:
- FastAPI: Web framework
- passlib: Password hashing
- python-jose: JWT handling
- prometheus_client: Metrics export
"""

# FastAPI Framework Imports
from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm

# Data Validation
from pydantic import BaseModel, EmailStr

# Security
from passlib.context import CryptContext  # Password hashing
from jose import JWTError, jwt  # JWT handling

# Utilities
from datetime import datetime, timedelta
from typing import Optional
import os

# ================================================================================
# APPLICATION SETUP
# ================================================================================

"""
Create FastAPI Application Instance

The FastAPI app serves as the main entry point for our authentication service.

Parameters:
- title: API name (shown in auto-generated docs)
- description: API purpose (shown in auto-generated docs)
- version: API version (for tracking)

FastAPI automatically generates:
- OpenAPI schema at /openapi.json
- Swagger UI docs at /docs
- ReDoc documentation at /redoc
"""
app = FastAPI(
    title="Auth Service",
    description="Authentication and authorization service for ThreatPulse platform",
    version="1.0.0",
)

"""
CORS Middleware Configuration

Cross-Origin Resource Sharing (CORS) controls which domains can access this API.

Current Configuration (Development):
- allow_origins=["*"]: Accept requests from any domain
- allow_credentials=True: Include cookies/authorization headers
- allow_methods=["*"]: Allow all HTTP methods (GET, POST, etc.)
- allow_headers=["*"]: Allow all headers

⚠️ SECURITY WARNING:
For production, restrict allowed origins to your actual frontend domain:
    allow_origins=["https://your-domain.com"]
"""
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ================================================================================
# SECURITY CONFIGURATION
# ================================================================================

"""
Password Context for Hashing

PassLib's CryptContext handles password hashing with bcrypt algorithm.
- bcrypt is secure against brute force attacks (computationally expensive)
- Automatically handles salt generation
- "deprecated='auto'" allows future algorithm migration

Why bcrypt?
- Adaptive cost factor (can increase as hardware improves)
- Built-in salt (prevents rainbow table attacks)
- Resistant to GPU/ASIC attacks
"""
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

"""
OAuth2 Password Bearer Token Scheme

This tells FastAPI to look for a Bearer token in the Authorization header.
- tokenUrl: Where clients get tokens (used by Swagger UI)
- Automatically validates token presence
- Integration with Depends() for protected routes

How it works:
1. Client calls /api/auth/login with credentials
2. Server returns {"access_token": "...", "token_type": "bearer"}
3. Client includes: Authorization: Bearer <token>
4. oauth2_scheme extracts token for validation
"""
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

"""
JWT Configuration

JSON Web Tokens (JWT) are used for stateless authentication.

Configuration:
- SECRET_KEY: Signs tokens (prevents tampering)
- ALGORITHM: HS256 (HMAC with SHA-256)
- ACCESS_TOKEN_EXPIRE_HOURS: Token validity duration

In production, SECRET_KEY must be:
- Kept secret (environment variable)
- Long and random (minimum 32 characters)
- Different per environment
"""
SECRET_KEY = os.getenv("JWT_SECRET", "supersecretjwtkey123")  # TODO: Change in production!
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_HOURS = int(os.getenv("JWT_EXPIRATION", "24"))

# ================================================================================
# DATA MODELS (PYDANTIC SCHEMAS)
# ================================================================================


class User(BaseModel):
    """
    User Model - Represents an authenticated user

    Attributes:
        id: Unique identifier (UUID in production)
        username: Display name for login
        email: User's email address (validated by EmailStr)
        role: Permission level
        is_active: Account status flag

    Roles:
        - admin: Full access to all features
        - analyst: Can manage incidents, view all data
        - viewer: Read-only access
    """

    id: str
    username: str
    email: EmailStr
    role: str
    is_active: bool = True


class UserCreate(BaseModel):
    """
    User Registration Model

    Used for creating new user accounts.
    Includes password which is hashed before storage.

    Default role is 'analyst' (least privilege principle).
    """

    username: str
    email: EmailStr
    password: str
    role: str = "analyst"  # Default to analyst role


class UserLogin(BaseModel):
    """
    User Login Model

    Simple credentials model for authentication.
    username acts as the primary identifier.
    """

    username: str
    password: str


class Token(BaseModel):
    """
    JWT Token Response Model

    Returned after successful authentication.

    Attributes:
        access_token: The JWT token string
        token_type: Always "bearer"
        user: User object for client state (frontend convenience)
    """

    access_token: str
    token_type: str
    user: User


class TokenData(BaseModel):
    """
    JWT Token Payload Model

    Contains data extracted from the JWT token.
    Currently only includes username (subject claim).

    The 'sub' (subject) claim in JWT identifies the user.
    """

    username: Optional[str] = None


# ================================================================================
# MOCK DATABASE (Replace with real database in production)
# ================================================================================

"""
Demo Users Database

This is an in-memory mock database for demonstration purposes.
In production, replace with a real database (PostgreSQL, MySQL, etc.).

Default Users:
- admin/admin: Administrator role (full access)
- analyst/analyst: Analyst role (read/write)

Password Hashing:
- Passwords are hashed using bcrypt
- The hash stores: algorithm, cost factor, salt, and hash
"""
fake_users_db = {
    "admin": {
        "id": "1",
        "username": "admin",
        "email": "admin@cybersecops.local",
        "hashed_password": pwd_context.hash("admin"),  # bcrypt hash
        "role": "admin",
        "is_active": True,
    },
    "analyst": {
        "id": "2",
        "username": "analyst",
        "email": "analyst@cybersecops.local",
        "hashed_password": pwd_context.hash("analyst"),
        "role": "analyst",
        "is_active": True,
    },
}

# ================================================================================
# AUTHENTICATION HELPER FUNCTIONS
# ================================================================================


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verify a password against its hash.

    Uses bcrypt which:
    - Extracts the salt from the hash
    - Hashes the plain password with same salt
    - Compares with stored hash

    Args:
        plain_password: User-provided password
        hashed_password: Stored bcrypt hash

    Returns:
        True if password matches, False otherwise

    Time Complexity: Intentionally slow (~100ms) to prevent brute force
    """
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    """
    Hash a password for storage.

    Uses bcrypt which:
    - Generates a random salt
    - Applies cost factor (work factor)
    - Produces hash in format: $2b$rounds$salt_hash

    Args:
        password: Plain text password

    Returns:
        Bcrypt hash string

    Security:
    - Salt is unique per password
    - Cost factor makes brute force attacks expensive
    - Store the entire hash (salt is embedded)
    """
    return pwd_context.hash(password)


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """
    Create a JWT access token.

    JWT Structure:
    - Header: Algorithm and token type (automatically added)
    - Payload: Claims (user data, expiration)
    - Signature: Verification (added by jose library)

    Args:
        data: Dictionary to encode (typically {"sub": username})
        expires_delta: Optional custom expiration time

    Returns:
        Encoded JWT string

    Example Token Payload:
    {
        "sub": "admin",           # Subject (username)
        "exp": 1704067200,        # Expiration timestamp
        "iat": 1703980800         # Issued at timestamp (auto-added)
    }
    """
    to_encode = data.copy()

    # Set expiration time
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        # Default expiration from config
        expire = datetime.utcnow() + timedelta(hours=ACCESS_TOKEN_EXPIRE_HOURS)

    # Add expiration to payload
    to_encode.update({"exp": expire})

    # Encode and sign the token
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


async def get_current_user(token: str = Depends(oauth2_scheme)) -> User:
    """
    FastAPI Dependency: Validate token and return user.

    This function is used as a dependency in protected routes:
        @app.get("/protected")
        async def protected_route(user: User = Depends(get_current_user)):

    How it works:
    1. oauth2_scheme extracts token from Authorization header
    2. Function decodes and validates token
    3. Retrieves user from database
    4. Returns User object if valid

    Args:
        token: Automatically extracted by oauth2_scheme

    Returns:
        User object for authenticated user

    Raises:
        HTTPException(401): If token is invalid or user not found
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        # Decode the JWT token
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])

        # Extract username from 'sub' claim
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception

        token_data = TokenData(username=username)

    except JWTError as e:
        # Token is invalid (tampered, expired, wrong signature)
        raise credentials_exception

    # Look up user in database
    user = fake_users_db.get(token_data.username)
    if user is None:
        raise credentials_exception

    # Return User model
    return User(
        id=user["id"],
        username=user["username"],
        email=user["email"],
        role=user["role"],
        is_active=user["is_active"],
    )


# ================================================================================
# API ENDPOINTS
# ================================================================================


@app.get("/health")
async def health():
    """
    Health Check Endpoint

    Used by monitoring systems (Prometheus, Kubernetes, load balancers)
    to verify the service is running.

    Returns:
        {"status": "healthy", "service": "auth"}

    Should return quickly (< 10ms ideally).
    Consider adding database connectivity check in production.
    """
    return {"status": "healthy", "service": "auth"}


@app.post("/api/auth/login", response_model=Token)
async def login(form_data: OAuth2PasswordRequestForm = Depends()):
    """
    User Login Endpoint

    Authenticates user credentials and returns JWT token.

    Uses OAuth2PasswordRequestForm:
    - Standard OAuth2 form (username/password)
    - Required by FastAPI for Swagger UI "Authorize" button
    - Content-Type: application/x-www-form-urlencoded

    Flow:
    1. Client POSTs username/password
    2. Server verifies credentials
    3. Server creates JWT token
    4. Returns token + user info

    Args:
        form_data: Username and password from form

    Returns:
        Token with access_token, token_type, and user info

    Raises:
        HTTPException(401): Invalid credentials

    Example Request:
        POST /api/auth/login
        Content-Type: application/x-www-form-urlencoded
        username=admin&password=admin

    Example Response:
        {
            "access_token": "eyJhbGciOiJIUzI1NiIs...",
            "token_type": "bearer",
            "user": {
                "id": "1",
                "username": "admin",
                "email": "admin@cybersecops.local",
                "role": "admin"
            }
        }
    """
    # Look up user in database
    user_dict = fake_users_db.get(form_data.username)
    if not user_dict:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Verify password (bcrypt comparison)
    if not verify_password(form_data.password, user_dict["hashed_password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Create JWT token
    access_token = create_access_token(data={"sub": user_dict["username"]})

    # Return token + user info
    return Token(
        access_token=access_token,
        token_type="bearer",
        user=User(
            id=user_dict["id"],
            username=user_dict["username"],
            email=user_dict["email"],
            role=user_dict["role"],
            is_active=user_dict["is_active"],
        ),
    )


@app.post("/api/auth/register", response_model=User)
async def register(user: UserCreate):
    """
    User Registration Endpoint

    Creates a new user account.

    Security Considerations:
    - Password is hashed before storage
    - Default role is 'analyst' (principle of least privilege)
    - Check for existing username

    In Production, Add:
    - Email verification
    - Password strength validation
    - Rate limiting
    - CAPTCHA

    Args:
        user: User registration data

    Returns:
        Created user object (without password)

    Raises:
        HTTPException(400): Username already exists
    """
    # Check if username already exists
    if user.username in fake_users_db:
        raise HTTPException(status_code=400, detail="Username already registered")

    # Hash password
    hashed_password = get_password_hash(user.password)

    # Create user record
    fake_users_db[user.username] = {
        "id": str(len(fake_users_db) + 1),
        "username": user.username,
        "email": user.email,
        "hashed_password": hashed_password,
        "role": user.role,
        "is_active": True,
    }

    # Return created user
    return User(
        id=fake_users_db[user.username]["id"],
        username=user.username,
        email=user.email,
        role=user.role,
        is_active=True,
    )


@app.get("/api/auth/me", response_model=User)
async def read_users_me(current_user: User = Depends(get_current_user)):
    """
    Get Current User Endpoint

    Returns the authenticated user's information.
    This is useful for:
    - Checking login status
    - Getting user details for UI
    - Verifying token validity

    Uses get_current_user dependency which:
    - Extracts token from Authorization header
    - Validates token
    - Retrieves user from database

    Args:
        current_user: Automatically injected by dependency

    Returns:
        Current authenticated user

    Example Request:
        GET /api/auth/me
        Authorization: Bearer eyJhbGciOiJIUzI1NiIs...

    Example Response:
        {
            "id": "1",
            "username": "admin",
            "email": "admin@cybersecops.local",
            "role": "admin",
            "is_active": true
        }
    """
    return current_user


@app.get("/metrics")
async def metrics():
    """
    Prometheus Metrics Endpoint

    Exposes metrics for monitoring in Prometheus format.
    This allows monitoring of:
    - Request counts
    - Response times
    - Error rates
    - Active connections

    Metrics are automatically collected by prometheus_client.

    Returns:
        Prometheus-formatted metrics text

    Prometheus Scrapes This Endpoint:
        scrape_interval: 15s ( configurable)
        metrics_path: /metrics

    Useful Metrics:
        http_requests_total{method, path, status} - Request counter
        http_request_duration_seconds{method, path} - Latency histogram
    """
    from prometheus_client import generate_latest

    return generate_latest()


# ================================================================================
# MAIN ENTRY POINT
# ================================================================================

if __name__ == "__main__":
    """
    Development Server Entry Point
    
    Run directly with: python main.py
    
    For Production, use:
        uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 4
    
    Uvicorn is an ASGI server that:
    - Handles HTTP requests
    - Manages WebSocket connections
    - Supports asyncio/async-await
    """
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000)

# Note: In production, use a process manager like Gunicorn + Uvicorn workers
