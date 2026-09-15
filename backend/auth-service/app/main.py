import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select

from app.api.v1.agents import router as agents_router
from app.api.v1.auth_routes import router as auth_router
from app.core.config import settings
from app.core.database import async_session_factory, close_db, init_db
from app.core.security import get_password_hash
from app.models.user import UserModel

logging.basicConfig(
    level=logging.DEBUG if settings.debug else logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)


async def seed_admin():
    async with async_session_factory() as session:
        result = await session.execute(select(UserModel).where(UserModel.username == "admin"))
        if not result.scalar_one_or_none():
            admin = UserModel(
                username="admin",
                email="admin@threatpulse.io",
                hashed_password=get_password_hash("admin"),
                role="admin",
                is_active=True,
            )
            session.add(admin)
            await session.commit()
            logger.info("Seeded admin user (admin/admin)")

        result = await session.execute(select(UserModel).where(UserModel.username == "analyst"))
        if not result.scalar_one_or_none():
            analyst = UserModel(
                username="analyst",
                email="analyst@threatpulse.io",
                hashed_password=get_password_hash("analyst"),
                role="analyst",
                is_active=True,
            )
            session.add(analyst)
            await session.commit()
            logger.info("Seeded analyst user (analyst/analyst)")


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info(f"Starting {settings.app_name}...")
    await init_db()
    await seed_admin()
    yield
    await close_db()
    logger.info("Shutdown complete")


from app.metrics import setup_metrics  # noqa: E402

app = FastAPI(
    title=settings.app_name,
    version="2.0.0",
    lifespan=lifespan,
)

setup_metrics(app)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(agents_router)


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "auth"}


@app.get("/metrics")
async def metrics():
    from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="0.0.0.0", port=8000)
