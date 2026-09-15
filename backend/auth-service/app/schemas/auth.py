from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr


class User(BaseModel):
    id: int
    username: str
    email: str
    role: str
    is_active: bool = True
    created_at: datetime | None = None
    last_login: datetime | None = None

    model_config = ConfigDict(from_attributes=True)


class UserCreate(BaseModel):
    username: str
    email: EmailStr
    password: str
    role: str = "analyst"


class UserUpdate(BaseModel):
    email: EmailStr | None = None
    role: str | None = None
    is_active: bool | None = None
    password: str | None = None


class ServiceAccount(BaseModel):
    id: int
    name: str
    description: str | None = None
    permissions: list[str] = []
    is_active: bool = True
    created_at: datetime | None = None
    last_used: datetime | None = None


class ServiceAccountResponse(ServiceAccount):
    api_key: str | None = None


class ServiceAccountCreate(BaseModel):
    name: str
    description: str | None = None
    permissions: list[str] = []
    is_active: bool = True


class ServiceLoginRequest(BaseModel):
    api_key: str
    service_name: str | None = None


class LoginRequest(BaseModel):
    username: str
    password: str


class Token(BaseModel):
    access_token: str
    token_type: str
    user: User | None = None
    service_account: ServiceAccount | None = None


class PasswordChange(BaseModel):
    current_password: str
    new_password: str


class AgentRegisterRequest(BaseModel):
    name: str


class AgentResponse(BaseModel):
    id: int
    name: str
    service_account_id: int
    created_by: int
    status: str = "pending"
    last_seen: datetime | None = None
    created_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)


class AgentRegisterResponse(BaseModel):
    agent: AgentResponse
    api_key: str
    token: str
    command: str
