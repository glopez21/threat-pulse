import os
import sys
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models.anomaly_detector import AnomalyDetector  # noqa: E402
from orchestrator.automation import AutomationEngine
from orchestrator.workflows.manager import WorkflowManager

from app.api.v1 import anomaly_router, automation_router, orchestrator_router
from app.core.config import settings
from app.services.ml_pipeline import load_model, ml_pipeline


@asynccontextmanager
async def lifespan(app: FastAPI):
    automation_engine = AutomationEngine(Path(settings.automation_data_dir))
    workflow_manager = WorkflowManager(automation_engine, Path(settings.workflow_file))
    await workflow_manager.start_scheduler()

    app.state.automation_engine = automation_engine
    app.state.workflow_manager = workflow_manager

    await ml_pipeline.start()
    detector = AnomalyDetector()
    load_model(detector)
    app.state.anomaly_detector = detector

    try:
        yield
    finally:
        await ml_pipeline.stop()
        await workflow_manager.stop_scheduler()


from app.metrics import setup_metrics  # noqa: E402

app = FastAPI(
    title="Security Orchestrator",
    description="AI-powered security orchestration with anomaly detection",
    version=settings.version,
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

app.include_router(anomaly_router, prefix="/api/v1/anomaly", tags=["anomaly"])
app.include_router(orchestrator_router, prefix="/api/v1/orchestrator", tags=["orchestrator"])
app.include_router(automation_router, prefix="/api/v1/automation", tags=["automation"])


@app.get("/")
async def root():
    return {
        "message": "Security Orchestrator API",
        "version": settings.version,
        "docs": "/docs",
        "endpoints": {
            "anomaly": "/api/v1/anomaly",
            "orchestrator": "/api/v1/orchestrator",
            "automation": "/api/v1/automation",
        },
    }


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "security-orchestrator"}
