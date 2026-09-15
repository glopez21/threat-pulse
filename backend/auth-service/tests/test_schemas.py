"""Tests for auth-service Pydantic schemas."""

from datetime import datetime

from app.schemas.auth import (
    AgentRegisterRequest,
    AgentRegisterResponse,
    AgentResponse,
    LoginRequest,
    Token,
    User,
    UserCreate,
)


class TestUserSchema:
    def test_user_create(self):
        u = UserCreate(username="testuser", email="test@example.com", password="secret123")
        assert u.username == "testuser"
        assert u.role == "analyst"

    def test_user_create_admin(self):
        u = UserCreate(username="admin", email="admin@example.com", password="secret", role="admin")
        assert u.role == "admin"

    def test_user_response(self):
        u = User(id=1, username="test", email="test@example.com", role="admin", is_active=True)
        assert u.id == 1
        assert u.is_active is True


class TestLoginRequest:
    def test_login(self):
        r = LoginRequest(username="admin", password="pass")
        assert r.username == "admin"
        assert r.password == "pass"


class TestToken:
    def test_token(self):
        t = Token(access_token="eyJ...", token_type="bearer")
        assert t.token_type == "bearer"
        assert t.access_token == "eyJ..."


class TestAgentSchemas:
    def test_agent_register_request(self):
        r = AgentRegisterRequest(name="webserver-01")
        assert r.name == "webserver-01"

    def test_agent_response(self):
        a = AgentResponse(
            id=1,
            name="agent-01",
            service_account_id=1,
            created_by=1,
            status="active",
            last_seen=datetime(2026, 1, 1),
        )
        assert a.name == "agent-01"
        assert a.status == "active"

    def test_agent_register_response(self):
        r = AgentRegisterResponse(
            agent=AgentResponse(id=1, name="test", service_account_id=1, created_by=1),
            api_key="key123",
            token="tok123",
            command="curl ...",
        )
        assert r.command == "curl ..."
