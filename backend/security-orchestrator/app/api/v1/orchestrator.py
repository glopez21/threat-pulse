import os
import sys
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

sys.path.insert(
    0,
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
)
from ai_agent.playbook_generator import PlaybookGenerator
from app.core.config import settings
from orchestrator.config import OrchestratorConfig
from orchestrator.runner import OrchestratorRunner

router = APIRouter()

runner_instance: OrchestratorRunner | None = None
_generator: PlaybookGenerator | None = None


def get_generator() -> PlaybookGenerator:
    global _generator
    if _generator is None:
        _generator = PlaybookGenerator(ollama_host=settings.ollama_host)
    return _generator


def get_runner():
    global runner_instance
    if runner_instance is None:
        config = OrchestratorConfig()
        runner_instance = OrchestratorRunner(config, verbose=False)
    return runner_instance


class AssessmentRequest(BaseModel):
    target: str
    run_port_scan: bool = True
    run_vuln_scan: bool = True
    ai_backend: str = "custom"


class AnalysisRequest(BaseModel):
    description: str
    cvss: float | None = 5.0
    cwe: str | None = None


@router.post("/assess")
async def run_assessment(request: AssessmentRequest):
    runner = get_runner()

    if request.ai_backend == "llama":
        runner.use_ai = True
    else:
        runner.use_ai = False

    try:
        results = runner.run_full_assessment(request.target)

        clean_results: dict[str, Any] = {}
        for key, value in results.items():
            if hasattr(value, "__dict__"):
                clean_results[key] = str(value)
            elif isinstance(value, dict):
                clean_key: dict[str, Any] = {}
                for k, v in value.items():
                    if hasattr(v, "__dict__"):
                        clean_key[k] = str(v)
                    else:
                        clean_key[k] = v
                clean_results[key] = clean_key
            else:
                clean_results[key] = value

        return {
            "status": "completed",
            "target": request.target,
            "results": clean_results,
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/analyze")
async def analyze_security(request: AnalysisRequest):
    runner = get_runner()

    try:
        if runner.custom_model:
            result = runner.custom_model.predict(
                description=request.description, cvss=request.cvss, cwe=request.cwe
            )
            return {"status": "analyzed", "result": result}
        else:
            return {
                "status": "error",
                "message": "No AI model available. Please train a model first.",
            }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/status")
async def get_orchestrator_status():
    runner = get_runner()

    return {
        "ai_client_available": (
            runner.ai_client is not None and runner.ai_client.is_available()
            if runner.ai_client
            else False
        ),
        "custom_model_loaded": runner.custom_model is not None,
        "results_count": len(runner.results),
        "scripts_dir": runner.config.get("scripts_dir"),
    }


@router.post("/generate-playbook")
async def generate_playbook(
    description: str = Query(..., min_length=10, max_length=2000),
    incident_type: str | None = Query(None),
):
    generator = get_generator()
    if generator.is_available():
        if incident_type:
            result = generator.generate_from_template(incident_type, {"description": description})
        else:
            result = generator.generate(description)
    else:
        result = generator.fallback_playbook(description)

    if not result:
        result = generator.fallback_playbook(description)

    return {"status": "generated", "llm_used": generator.is_available(), "playbook": result}


@router.get("/generator-status")
async def generator_status():
    generator = get_generator()
    return {
        "ollama_available": generator.is_available(),
        "models": generator.client.list_models() if generator.is_available() else [],
    }


@router.get("/health")
async def health():
    return {"status": "healthy", "service": "security-orchestrator"}
