from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from app.api.v1 import scans, vulnerabilities
from app.core.database import close_db, engine, init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    # Ensure new schema columns exist (non-destructive)
    try:
        async with engine.begin() as conn:
            await conn.execute(text("""
                    ALTER TABLE vulnerabilities
                        ADD COLUMN IF NOT EXISTS analyst VARCHAR(100),
                        ADD COLUMN IF NOT EXISTS analyst_notes TEXT,
                        ADD COLUMN IF NOT EXISTS analyzed_at TIMESTAMPTZ,
                        ADD COLUMN IF NOT EXISTS forwarded_to_augur BOOLEAN DEFAULT FALSE,
                        ADD COLUMN IF NOT EXISTS augur_forwarded_at TIMESTAMPTZ;
                    """))
    except Exception as e:
        # Log and continue; service still runs with existing schema
        print(f"Warning: could not ensure schema for vulnerabilities: {e}")
    yield
    await close_db()


from app.metrics import setup_metrics  # noqa: E402

app = FastAPI(
    title="Vulnerability Scanner",
    description="Automated vulnerability assessment and scanning",
    version="1.0.0",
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

app.include_router(scans.router, prefix="/api/v1/scans", tags=["scans"])
app.include_router(
    vulnerabilities.router, prefix="/api/v1/vulnerabilities", tags=["vulnerabilities"]
)


@app.get("/")
async def root():
    return {"message": "Vulnerability Scanner API", "docs": "/docs"}


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "vuln-scanner"}
