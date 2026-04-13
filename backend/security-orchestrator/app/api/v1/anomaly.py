from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import List, Dict, Any, Optional
import numpy as np
import sys
import os

sys.path.insert(
    0,
    os.path.dirname(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ),
)
from models.anomaly_detector import AnomalyDetector

router = APIRouter()

detector_instance: Optional[AnomalyDetector] = None


def get_detector():
    global detector_instance
    if detector_instance is None:
        detector_instance = AnomalyDetector()
    return detector_instance


class NetworkTrafficSample(BaseModel):
    bytes_sent: float
    bytes_received: float
    packets_sent: float
    packets_received: float
    connection_duration: float
    unique_destinations: float
    port_diversity: float
    protocol_count: float
    failed_connections: float
    avg_packet_size: float


class UserActivitySample(BaseModel):
    login_hour: float
    login_frequency: float
    unique_ips: float
    files_accessed: float
    api_calls_made: float
    data_downloaded: float
    data_uploaded: float
    failed_logins: float
    off_hours_activity: float
    weekend_activity: float


class TrainRequest(BaseModel):
    data_type: str
    samples: List[Dict[str, Any]]


class AnomalyRequest(BaseModel):
    data_type: str
    sample: Dict[str, Any]


@router.post("/train")
async def train_baseline(request: TrainRequest):
    detector = get_detector()
    import pandas as pd

    df = pd.DataFrame(request.samples)

    try:
        if request.data_type == "network":
            stats = detector.train_network_baseline(df)
        elif request.data_type == "user":
            stats = detector.train_user_baseline(df)
        elif request.data_type == "process":
            stats = detector.train_process_baseline(df)
        else:
            raise HTTPException(
                status_code=400, detail=f"Unknown data type: {request.data_type}"
            )

        return {
            "status": "trained",
            "data_type": request.data_type,
            "samples_trained": stats.get("samples_trained", len(request.samples)),
            "features_used": stats.get("features_used", []),
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/detect/network")
async def detect_network_anomaly(sample: NetworkTrafficSample):
    detector = get_detector()

    try:
        arr = np.array(
            [
                [
                    sample.bytes_sent,
                    sample.bytes_received,
                    sample.packets_sent,
                    sample.packets_received,
                    sample.connection_duration,
                    sample.unique_destinations,
                    sample.port_diversity,
                    sample.protocol_count,
                    sample.failed_connections,
                    sample.avg_packet_size,
                ]
            ]
        )

        if "network" not in detector.models:
            detector.train_network_baseline(get_default_network_data())

        result = detector.detect_network_anomaly(arr)
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/detect/user")
async def detect_user_anomaly(sample: UserActivitySample):
    detector = get_detector()

    try:
        arr = np.array(
            [
                [
                    sample.login_hour,
                    sample.login_frequency,
                    sample.unique_ips,
                    sample.files_accessed,
                    sample.api_calls_made,
                    sample.data_downloaded,
                    sample.data_uploaded,
                    sample.failed_logins,
                    sample.off_hours_activity,
                    sample.weekend_activity,
                ]
            ]
        )

        if "user" not in detector.models:
            detector.train_user_baseline(get_default_user_data())

        result = detector.detect_user_anomaly(arr)
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/detect")
async def detect_anomaly(request: AnomalyRequest):
    detector = get_detector()

    try:
        values = list(request.sample.values())
        arr = np.array([values])

        if request.data_type == "network":
            if "network" not in detector.models:
                detector.train_network_baseline(get_default_network_data())
            result = detector.detect_network_anomaly(arr)
        elif request.data_type == "user":
            if "user" not in detector.models:
                detector.train_user_baseline(get_default_user_data())
            result = detector.detect_user_anomaly(arr)
        else:
            raise HTTPException(
                status_code=400, detail=f"Unknown data type: {request.data_type}"
            )

        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/status")
async def get_detector_status():
    detector = get_detector()
    return {
        "models_loaded": list(detector.models.keys()),
        "baselines_trained": list(detector.baselines.keys()),
        "available_models": ["network", "user", "process"],
    }


def get_default_network_data():
    import pandas as pd

    np.random.seed(42)
    return pd.DataFrame(
        {
            "bytes_sent": np.random.lognormal(8, 0.5, 100),
            "bytes_received": np.random.lognormal(9, 0.5, 100),
            "packets_sent": np.random.lognormal(6, 0.3, 100),
            "packets_received": np.random.lognormal(6, 0.3, 100),
            "connection_duration": np.random.exponential(60, 100),
            "unique_destinations": np.random.poisson(20, 100),
            "port_diversity": np.random.poisson(10, 100),
            "protocol_count": np.random.poisson(3, 100),
            "failed_connections": np.random.poisson(2, 100),
            "avg_packet_size": np.random.normal(1400, 200, 100),
        }
    )


def get_default_user_data():
    import pandas as pd

    np.random.seed(42)
    return pd.DataFrame(
        {
            "login_hour": np.random.normal(14, 3, 100),
            "login_frequency": np.random.poisson(5, 100),
            "unique_ips": np.random.poisson(3, 100),
            "files_accessed": np.random.poisson(20, 100),
            "api_calls_made": np.random.poisson(100, 100),
            "data_downloaded": np.random.lognormal(6, 0.5, 100),
            "data_uploaded": np.random.lognormal(5, 0.5, 100),
            "failed_logins": np.random.poisson(1, 100),
            "off_hours_activity": np.random.poisson(0, 100),
            "weekend_activity": np.random.poisson(0, 100),
        }
    )
