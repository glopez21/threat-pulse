from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1 import evidence, incidents, playbooks
from app.core.database import close_db, init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield
    await close_db()


app = FastAPI(
    title="Incident Response Platform",
    description="Incident response and automation platform",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(incidents.router, prefix="/api/v1/incidents", tags=["incidents"])
app.include_router(playbooks.router, prefix="/api/v1", tags=["playbooks"])
app.include_router(evidence.router, prefix="/api/v1", tags=["evidence"])


@app.get("/")
async def root():
    return {"message": "Incident Response Platform API", "docs": "/docs"}


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "incident-response"}
