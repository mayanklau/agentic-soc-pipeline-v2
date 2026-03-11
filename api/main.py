"""
Agentic SOC Pipeline — FastAPI Application
Provides REST APIs for HITL, incidents, metrics, and pipeline control.
"""

import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from config.logger import configure_logging, get_logger
from config.settings import settings
from ingestion.kafka_client import kafka_producer
from memory.chroma_store import chroma_store
from memory.neo4j_store import neo4j_store
from memory.redis_store import redis_store

from api.routes import alerts, hitl, incidents, metrics, pipeline

logger = get_logger(__name__)


# ─────────────────────────────────────────
# LIFESPAN (startup / shutdown)
# ─────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging()
    logger.info("app.startup", version=settings.version, env=settings.environment)

    # Connect all stores
    await redis_store.connect()
    try:
        await neo4j_store.connect()
    except Exception as e:
        logger.warning("neo4j.unavailable", error=str(e))

    try:
        await chroma_store.connect()
    except Exception as e:
        logger.warning("chroma.unavailable", error=str(e))

    await kafka_producer.start()

    yield

    # Shutdown
    logger.info("app.shutdown")
    await kafka_producer.stop()
    await redis_store.disconnect()
    await neo4j_store.disconnect()


# ─────────────────────────────────────────
# APP
# ─────────────────────────────────────────

app = FastAPI(
    title=settings.app_name,
    version=settings.version,
    description="Production-grade Agentic SOC Pipeline API",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register routers
app.include_router(alerts.router, prefix="/api/v1/alerts", tags=["Alerts"])
app.include_router(incidents.router, prefix="/api/v1/incidents", tags=["Incidents"])
app.include_router(hitl.router, prefix="/api/v1/hitl", tags=["HITL"])
app.include_router(metrics.router, prefix="/api/v1/metrics", tags=["Metrics"])
app.include_router(pipeline.router, prefix="/api/v1/pipeline", tags=["Pipeline"])


@app.get("/health", tags=["Health"])
async def health():
    return {"status": "ok", "version": settings.version, "environment": settings.environment}


@app.get("/ready", tags=["Health"])
async def readiness():
    checks = {}
    try:
        await redis_store.client.ping()
        checks["redis"] = "ok"
    except Exception:
        checks["redis"] = "unavailable"
    return JSONResponse(content={"checks": checks}, status_code=200)
