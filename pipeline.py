"""
Pipeline Orchestrator
Starts all pipeline stages as concurrent async workers.
Each stage runs in its own task, consuming from Kafka and publishing downstream.
"""

import asyncio
import signal
import sys

from config.logger import configure_logging, get_logger
from config.settings import settings
from ingestion.kafka_client import kafka_producer
from memory.chroma_store import chroma_store
from memory.neo4j_store import neo4j_store
from memory.redis_store import redis_store

logger = get_logger(__name__)


async def run_pipeline(use_mock: bool = True) -> None:
    configure_logging()

    # ── Bootstrap infrastructure ──────────────────────────────────────────────
    logger.info("pipeline.bootstrapping")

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

    # ── Import agents (after infra is up) ────────────────────────────────────
    from ingestion.ingester import LogIngester, MockLogGenerator
    from normalization.normalizer import NormalizationEngine
    from agents.detection.detection_agent import DetectionAgent
    from agents.triage.triage_agent import TriageAgent
    from agents.correlation.bead_memory import BeadMemoryEngine
    from agents.investigation.investigation_agent import InvestigationAgent
    from agents.response.response_agent import ResponseAgent
    from compliance.compliance_engine import ComplianceEngine

    # ── Instantiate agents ────────────────────────────────────────────────────
    connectors = [MockLogGenerator()] if use_mock else None
    ingester = LogIngester(connectors=connectors)
    normalizer = NormalizationEngine()
    detector = DetectionAgent()
    triager = TriageAgent()
    correlator = BeadMemoryEngine()
    investigator = InvestigationAgent()
    responder = ResponseAgent()
    compliance = ComplianceEngine()

    # ── Start all pipeline stages concurrently ────────────────────────────────
    tasks = [
        asyncio.create_task(ingester.start(),         name="ingester"),
        asyncio.create_task(normalizer.run(),         name="normalizer"),
        asyncio.create_task(detector.run(),           name="detection"),
        asyncio.create_task(triager.run(),            name="triage"),
        asyncio.create_task(correlator.run(),         name="correlation"),
        asyncio.create_task(investigator.run(),       name="investigation"),
        asyncio.create_task(responder.run(),          name="response"),
        asyncio.create_task(compliance.run(),         name="compliance"),
    ]

    logger.info("pipeline.all_agents_started", count=len(tasks))

    # ── Graceful shutdown handler ─────────────────────────────────────────────
    def _shutdown(sig, frame):
        logger.info("pipeline.shutdown_signal", signal=sig)
        for task in tasks:
            task.cancel()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        await asyncio.gather(*tasks, return_exceptions=True)
    except Exception as e:
        logger.error("pipeline.fatal", error=str(e))
    finally:
        await kafka_producer.stop()
        await redis_store.disconnect()
        await neo4j_store.disconnect()
        logger.info("pipeline.stopped")


if __name__ == "__main__":
    use_mock = "--mock" in sys.argv or True  # default to mock
    asyncio.run(run_pipeline(use_mock=use_mock))
