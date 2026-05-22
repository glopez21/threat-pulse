from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from ueba_service.config import settings

engine = create_async_engine(settings.DATABASE_URL, echo=False, pool_size=20, max_overflow=10)
async_session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


async def get_db_session() -> AsyncSession:
    async with async_session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


async def init_db():
    from ueba_service.db.models import Base

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
