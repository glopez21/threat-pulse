from fastapi import APIRouter

from app.services.correlation_engine import engine

router = APIRouter()


@router.get("")
async def get_statistics():
    stats = engine.get_statistics()
    return {"status": "ok", "data": stats}


@router.get("/buffer")
async def get_buffer_status():
    return {
        "buffered_events": sum(len(v) for v in engine._event_buffer.values()),
        "active_sessions": len(engine.state_tracker._sessions),
        "buffer_keys": list(engine._event_buffer.keys()),
    }


@router.post("/buffer/clear")
async def clear_buffer():
    engine.clear_buffer()
    return {"status": "ok", "message": "Event buffer cleared"}
