from __future__ import annotations

from typing import cast

from fastapi import APIRouter, HTTPException, Request

from api.schemas import AskRequest, AskResponse, SchemaResponse, SessionResponse

router = APIRouter()


@router.post("/ask", response_model=AskResponse)
async def ask(req: Request, body: AskRequest) -> AskResponse:
    state = req.app.state
    classification = await state.query_router.classify(body.question)

    session_id = body.session_id
    if session_id:
        await state.session_manager.add_message(session_id, "user", body.question)
    else:
        session_id = await state.session_manager.create_session()
        await state.session_manager.add_message(session_id, "user", body.question)

    if classification["query_type"] in ("graph_query", "metric", "historical"):
        try:
            schema = await state.neo4j_client.get_schema()
            cypher = await state.cypher_generator.generate(body.question, schema)
            results = await state.neo4j_executor.execute(cypher)
        except Exception:
            cypher = None
            results = []
    else:
        cypher = None
        results = []

    response = await state.answer_synthesizer.synthesize(
        question=body.question,
        cypher_results=results,
        cypher_query=cypher,
    )

    if session_id:
        await state.session_manager.add_message(session_id, "assistant", response.answer)

    return cast(AskResponse, response)


@router.get("/sessions", response_model=list[SessionResponse])
async def list_sessions(request: Request) -> list[SessionResponse]:
    state = request.app.state
    sessions = await state.session_manager.list_sessions()
    result = []
    for s in sessions:
        full = await state.session_manager.get_session(s["session_id"])
        if full:
            result.append(
                SessionResponse(
                    session_id=full["session_id"],
                    messages=full["messages"],
                    created_at=full["created_at"],
                    updated_at=full["updated_at"],
                )
            )
    return result


@router.get("/sessions/{session_id}", response_model=SessionResponse)
async def get_session(request: Request, session_id: str) -> SessionResponse:
    state = request.app.state
    session = await state.session_manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    return SessionResponse(
        session_id=session["session_id"],
        messages=session["messages"],
        created_at=session["created_at"],
        updated_at=session["updated_at"],
    )


@router.delete("/sessions/{session_id}")
async def delete_session(request: Request, session_id: str) -> dict:
    state = request.app.state
    deleted = await state.session_manager.delete_session(session_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Session not found")
    return {"status": "deleted", "session_id": session_id}


@router.get("/schema", response_model=SchemaResponse)
async def get_schema(request: Request) -> SchemaResponse:
    from neo4j_client.client import Neo4jClient

    client = Neo4jClient()
    try:
        schema = await client.get_schema()
        return SchemaResponse(**schema)
    finally:
        await client.close()
