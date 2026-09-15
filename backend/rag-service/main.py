from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from api.router import router
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from llm.client import OllamaClient
from neo4j_client.client import Neo4jClient
from neo4j_client.schema import SchemaProvider
from pipeline.answer_synthesizer import AnswerSynthesizer
from pipeline.cypher_generator import CypherQueryGenerator
from pipeline.neo4j_executor import Neo4jExecutor
from pipeline.router import QueryRouter
from sessions.manager import SessionManager

from config import settings


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator:
    neo4j_client = Neo4jClient(
        uri=settings.NEO4J_URI,
        user=settings.NEO4J_USER,
        password=settings.NEO4J_PASSWORD,
    )
    schema_provider = SchemaProvider(neo4j_client)
    llm_client = OllamaClient(
        base_url=settings.OLLAMA_BASE_URL,
        model=settings.OLLAMA_MODEL,
    )
    app.state.neo4j_client = neo4j_client
    app.state.schema_provider = schema_provider
    app.state.llm_client = llm_client
    app.state.query_router = QueryRouter(llm_client=llm_client)
    app.state.cypher_generator = CypherQueryGenerator(llm_client, schema_provider)
    app.state.neo4j_executor = Neo4jExecutor(neo4j_client)
    app.state.answer_synthesizer = AnswerSynthesizer(llm_client)
    app.state.session_manager = SessionManager()
    await app.state.session_manager.initialize()

    yield

    if neo4j_client:
        await neo4j_client.close()
    if llm_client:
        await llm_client.close()
    if app.state.session_manager:
        await app.state.session_manager.close()


from metrics import setup_metrics  # noqa: E402

app = FastAPI(
    title="Threat Pulse RAG Service",
    description="RAG-powered Threat Intelligence Q&A service",
    version="0.1.0",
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

app.include_router(router, prefix="/api/rag")


@app.get("/health")
async def health():
    return {"status": "ok", "service": "rag-service"}
