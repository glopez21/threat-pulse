from fastapi import FastAPI, HTTPException, Depends, status, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel, EmailStr
from passlib.context import CryptContext
from jose import JWTError, jwt
from sqlalchemy import create_engine, Column, Integer, String, Boolean, DateTime, func, Text
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
from datetime import datetime, timedelta
from typing import Optional, List
import os
import secrets
import hashlib
import hmac

app = FastAPI(title="Auth Service", version="2.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- Database ---

DATABASE_URL = os.getenv(
    "DATABASE_URL", "postgresql://threatpulse:threatpulse123@localhost:5432/threatpulse"
)
engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class UserModel(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(100), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(20), default="analyst")
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    last_login = Column(DateTime(timezone=True), nullable=True)


Base.metadata.create_all(bind=engine)


class ServiceAccountModel(Base):
    __tablename__ = "service_accounts"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), unique=True, nullable=False, index=True)
    description = Column(String(255), nullable=True)
    api_key_hash = Column(String(64), unique=True, nullable=False)
    permissions = Column(Text, default="")
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    last_used = Column(DateTime(timezone=True), nullable=True)


Base.metadata.create_all(bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# --- Schemas ---


class User(BaseModel):
    id: int
    username: str
    email: str
    role: str
    is_active: bool = True
    created_at: Optional[datetime] = None
    last_login: Optional[datetime] = None

    class Config:
        from_attributes = True


class UserCreate(BaseModel):
    username: str
    email: EmailStr
    password: str
    role: str = "analyst"


class UserUpdate(BaseModel):
    email: Optional[EmailStr] = None
    role: Optional[str] = None
    is_active: Optional[bool] = None
    password: Optional[str] = None


class ServiceAccount(BaseModel):
    id: int
    name: str
    description: Optional[str] = None
    permissions: List[str] = []
    is_active: bool = True
    created_at: Optional[datetime] = None
    last_used: Optional[datetime] = None


class ServiceAccountResponse(ServiceAccount):
    api_key: Optional[str] = None


class ServiceAccountCreate(BaseModel):
    name: str
    description: Optional[str] = None
    permissions: List[str] = []
    is_active: bool = True


class ServiceLoginRequest(BaseModel):
    api_key: str
    service_name: Optional[str] = None


class LoginRequest(BaseModel):
    username: str
    password: str


class Token(BaseModel):
    access_token: str
    token_type: str
    user: Optional[User] = None
    service_account: Optional[ServiceAccount] = None


class PasswordChange(BaseModel):
    current_password: str
    new_password: str


# --- Security ---

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

SECRET_KEY = os.getenv("JWT_SECRET", "supersecretjwtkey123")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_HOURS = int(os.getenv("JWT_EXPIRATION_HOURS", "24"))


def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password):
    return pwd_context.hash(password)


def hash_api_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode()).hexdigest()


def verify_api_key(api_key: str, api_key_hash: str) -> bool:
    return hmac.compare_digest(hash_api_key(api_key), api_key_hash)


def serialize_permissions(perms: Optional[List[str]]) -> str:
    if not perms:
        return ""
    return ",".join(sorted(set(p.strip() for p in perms if p)))


def deserialize_permissions(value: Optional[str]) -> List[str]:
    if not value:
        return []
    return [p for p in value.split(",") if p]


def service_account_to_schema(account: ServiceAccountModel) -> ServiceAccount:
    return ServiceAccount(
        id=account.id,
        name=account.name,
        description=account.description,
        permissions=deserialize_permissions(account.permissions),
        is_active=account.is_active,
        created_at=account.created_at,
        last_used=account.last_used,
    )


def generate_api_key() -> str:
    return secrets.token_urlsafe(48)


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(hours=ACCESS_TOKEN_EXPIRE_HOURS))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


async def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if username is None:
            raise credentials_exception
    except JWTError:
        raise credentials_exception
    user = db.query(UserModel).filter(UserModel.username == username).first()
    if user is None:
        raise credentials_exception
    if not user.is_active:
        raise HTTPException(status_code=400, detail="Inactive user")
    return User.from_orm(user)


async def require_admin(current_user: User = Depends(get_current_user)):
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    return current_user


# --- Seed ---


def seed_admin():
    db = SessionLocal()
    try:
        if not db.query(UserModel).filter(UserModel.username == "admin").first():
            admin = UserModel(
                username="admin",
                email="admin@threatpulse.io",
                hashed_password=get_password_hash("admin"),
                role="admin",
                is_active=True,
            )
            db.add(admin)
            db.commit()
            print("Seeded admin user (admin/admin)")
        if not db.query(UserModel).filter(UserModel.username == "analyst").first():
            analyst = UserModel(
                username="analyst",
                email="analyst@threatpulse.io",
                hashed_password=get_password_hash("analyst"),
                role="analyst",
                is_active=True,
            )
            db.add(analyst)
            db.commit()
            print("Seeded analyst user (analyst/analyst)")
    finally:
        db.close()


seed_admin()


# --- Endpoints ---


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "auth"}


@app.post("/api/auth/login", response_model=Token)
async def login(request: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(UserModel).filter(UserModel.username == request.username).first()
    if not user or not verify_password(request.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
        )
    if not user.is_active:
        raise HTTPException(status_code=400, detail="Inactive user")

    user.last_login = datetime.utcnow()
    db.commit()
    db.refresh(user)

    access_token = create_access_token(data={"sub": user.username})
    return Token(
        access_token=access_token,
        token_type="bearer",
        user=User.from_orm(user),
        service_account=None,
    )


@app.post("/api/auth/service-login", response_model=Token)
async def service_login(request: ServiceLoginRequest, db: Session = Depends(get_db)):
    api_key_hash = hash_api_key(request.api_key)
    account = (
        db.query(ServiceAccountModel)
        .filter(ServiceAccountModel.api_key_hash == api_key_hash, ServiceAccountModel.is_active.is_(True))
        .first()
    )
    if not account:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")

    account.last_used = datetime.utcnow()
    db.commit()
    db.refresh(account)

    access_token = create_access_token(data={"sub": f"service:{account.name}", "type": "service_account"})
    service_schema = service_account_to_schema(account)
    return Token(
        access_token=access_token,
        token_type="bearer",
        user=None,
        service_account=service_schema,
    )


@app.post("/api/auth/service-accounts", response_model=ServiceAccountResponse)
async def create_service_account(
    data: ServiceAccountCreate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if db.query(ServiceAccountModel).filter(ServiceAccountModel.name == data.name).first():
        raise HTTPException(status_code=400, detail="Service account name already exists")

    api_key = generate_api_key()
    account = ServiceAccountModel(
        name=data.name,
        description=data.description,
        api_key_hash=hash_api_key(api_key),
        permissions=serialize_permissions(data.permissions),
        is_active=data.is_active,
    )
    db.add(account)
    db.commit()
    db.refresh(account)

    response = ServiceAccountResponse(**service_account_to_schema(account).model_dump(), api_key=api_key)
    return response


@app.get("/api/auth/service-accounts", response_model=List[ServiceAccount])
async def list_service_accounts(
    current_user: User = Depends(require_admin), db: Session = Depends(get_db)
):
    accounts = db.query(ServiceAccountModel).order_by(ServiceAccountModel.created_at.desc()).all()
    return [service_account_to_schema(account) for account in accounts]


@app.post("/api/auth/register", response_model=User)
async def register(
    user: UserCreate, current_user: User = Depends(require_admin), db: Session = Depends(get_db)
):
    if db.query(UserModel).filter(UserModel.username == user.username).first():
        raise HTTPException(status_code=400, detail="Username already registered")
    if db.query(UserModel).filter(UserModel.email == user.email).first():
        raise HTTPException(status_code=400, detail="Email already registered")

    db_user = UserModel(
        username=user.username,
        email=user.email,
        hashed_password=get_password_hash(user.password),
        role=user.role,
    )
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    return User.from_orm(db_user)


@app.get("/api/auth/me", response_model=User)
async def read_users_me(current_user: User = Depends(get_current_user)):
    return current_user


@app.get("/api/auth/users", response_model=List[User])
async def list_users(
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
    skip: int = 0,
    limit: int = 50,
):
    users = db.query(UserModel).offset(skip).limit(limit).all()
    return [User.from_orm(u) for u in users]


@app.patch("/api/auth/users/{user_id}", response_model=User)
async def update_user(
    user_id: int,
    update: UserUpdate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    user = db.query(UserModel).filter(UserModel.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if update.email is not None:
        user.email = update.email
    if update.role is not None:
        user.role = update.role
    if update.is_active is not None:
        user.is_active = update.is_active
    if update.password is not None:
        user.hashed_password = get_password_hash(update.password)
    db.commit()
    db.refresh(user)
    return User.from_orm(user)


@app.delete("/api/auth/users/{user_id}")
async def delete_user(
    user_id: int,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if current_user.id == user_id:
        raise HTTPException(status_code=400, detail="Cannot delete your own account")
    user = db.query(UserModel).filter(UserModel.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    db.delete(user)
    db.commit()
    return {"status": "deleted"}


@app.post("/api/auth/change-password")
async def change_password(
    request: PasswordChange,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user = db.query(UserModel).filter(UserModel.id == current_user.id).first()
    if not verify_password(request.current_password, user.hashed_password):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    user.hashed_password = get_password_hash(request.new_password)
    db.commit()
    return {"status": "password_changed"}


@app.get("/metrics")
async def metrics():
    from prometheus_client import generate_latest

    return generate_latest()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000)
