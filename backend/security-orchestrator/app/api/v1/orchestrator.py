from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import Optional, List, Dict, Any
import sys
import os

sys.path.insert(
    0,
    os.path.dirname(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ),
)
from orchestrator.runner import OrchestratorRunner
from orchestrator.config import OrchestratorConfig

router = APIRouter()

runner_instance: Optional[OrchestratorRunner] = None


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
    cvss: Optional[float] = 5.0
    cwe: Optional[str] = None


@router.post("/assess")
async def run_assessment(request: AssessmentRequest):
    runner = get_runner()

    if request.ai_backend == "llama":
        runner.use_ai = True
    else:
        runner.use_ai = False

    try:
        results = runner.run_full_assessment(request.target)

        clean_results = {}
        for key, value in results.items():
            if hasattr(value, "__dict__"):
                clean_results[key] = str(value)
            elif isinstance(value, dict):
                clean_key = {}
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
        "ai_client_available": runner.ai_client is not None
        and runner.ai_client.is_available()
        if runner.ai_client
        else False,
        "custom_model_loaded": runner.custom_model is not None,
        "results_count": len(runner.results),
        "scripts_dir": runner.config.get("scripts_dir"),
    }


@router.get("/health")
async def health():
    return {"status": "healthy", "service": "security-orchestrator"}
