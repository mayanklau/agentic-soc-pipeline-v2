"""
Neo4j store — attack chain graphs, Bead Memory persistence.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional

from neo4j import AsyncGraphDatabase, AsyncDriver

from config.logger import get_logger
from config.models import BeadNode, CorrelatedAlert, InvestigationReport
from config.settings import settings

logger = get_logger(__name__)


class Neo4jStore:
    def __init__(self):
        self._driver: Optional[AsyncDriver] = None

    async def connect(self) -> None:
        cfg = settings.neo4j
        self._driver = AsyncGraphDatabase.driver(
            cfg.uri,
            auth=(cfg.username, cfg.password),
        )
        await self._driver.verify_connectivity()
        await self._create_constraints()
        logger.info("neo4j.connected", uri=cfg.uri)

    async def disconnect(self) -> None:
        if self._driver:
            await self._driver.close()

    async def _create_constraints(self) -> None:
        constraints = [
            "CREATE CONSTRAINT event_id IF NOT EXISTS FOR (e:Event) REQUIRE e.id IS UNIQUE",
            "CREATE CONSTRAINT alert_id IF NOT EXISTS FOR (a:Alert) REQUIRE a.id IS UNIQUE",
            "CREATE CONSTRAINT host_name IF NOT EXISTS FOR (h:Host) REQUIRE h.name IS UNIQUE",
            "CREATE CONSTRAINT user_name IF NOT EXISTS FOR (u:User) REQUIRE u.name IS UNIQUE",
            "CREATE CONSTRAINT ip_address IF NOT EXISTS FOR (i:IP) REQUIRE i.address IS UNIQUE",
        ]
        async with self._driver.session(database=settings.neo4j.database) as session:
            for cypher in constraints:
                try:
                    await session.run(cypher)
                except Exception:
                    pass  # Constraint may already exist

    # ── Bead Chain Storage ─────────────────────────────────────────────────────

    async def store_bead_chain(self, alert: CorrelatedAlert) -> str:
        """
        Persist a correlated alert as a connected Bead chain in Neo4j.
        Each BeadNode becomes an Event node; consecutive beads are linked
        with FOLLOWED_BY relationships.
        """
        async with self._driver.session(database=settings.neo4j.database) as session:
            # Create Alert node
            await session.run(
                """
                MERGE (a:Alert {id: $id})
                SET a.campaign_id = $campaign_id,
                    a.severity = $severity,
                    a.is_campaign = $is_campaign,
                    a.created_at = $created_at
                """,
                id=alert.id,
                campaign_id=alert.campaign_id or "",
                severity=alert.severity.value,
                is_campaign=alert.is_campaign,
                created_at=alert.correlated_at.isoformat(),
            )

            # Create Event nodes and chain them
            prev_id = None
            for bead in alert.bead_chain:
                await session.run(
                    """
                    MERGE (e:Event {id: $id})
                    SET e.timestamp = $timestamp,
                        e.tactic = $tactic,
                        e.technique = $technique,
                        e.host = $host,
                        e.user = $user,
                        e.source_ip = $source_ip
                    WITH e
                    MATCH (a:Alert {id: $alert_id})
                    MERGE (a)-[:CONTAINS]->(e)
                    """,
                    id=bead.event_id,
                    timestamp=bead.timestamp.isoformat(),
                    tactic=bead.tactic or "",
                    technique=bead.technique or "",
                    host=bead.host or "",
                    user=bead.user or "",
                    source_ip=bead.source_ip or "",
                    alert_id=alert.id,
                )

                if bead.host:
                    await session.run(
                        """
                        MERGE (h:Host {name: $host})
                        WITH h
                        MATCH (e:Event {id: $event_id})
                        MERGE (e)-[:ON_HOST]->(h)
                        """,
                        host=bead.host,
                        event_id=bead.event_id,
                    )

                if bead.user:
                    await session.run(
                        """
                        MERGE (u:User {name: $user})
                        WITH u
                        MATCH (e:Event {id: $event_id})
                        MERGE (e)-[:BY_USER]->(u)
                        """,
                        user=bead.user,
                        event_id=bead.event_id,
                    )

                if prev_id:
                    await session.run(
                        """
                        MATCH (e1:Event {id: $prev_id}), (e2:Event {id: $curr_id})
                        MERGE (e1)-[:FOLLOWED_BY]->(e2)
                        """,
                        prev_id=prev_id,
                        curr_id=bead.event_id,
                    )

                prev_id = bead.event_id

        logger.info("neo4j.bead_chain_stored", alert_id=alert.id, nodes=len(alert.bead_chain))
        return alert.id

    # ── Attack Chain Query ─────────────────────────────────────────────────────

    async def get_attack_chain(self, alert_id: str) -> List[Dict[str, Any]]:
        async with self._driver.session(database=settings.neo4j.database) as session:
            result = await session.run(
                """
                MATCH (a:Alert {id: $alert_id})-[:CONTAINS]->(e:Event)
                OPTIONAL MATCH (e)-[:ON_HOST]->(h:Host)
                OPTIONAL MATCH (e)-[:BY_USER]->(u:User)
                RETURN e, h.name as host, u.name as user
                ORDER BY e.timestamp ASC
                """,
                alert_id=alert_id,
            )
            chain = []
            async for record in result:
                node = dict(record["e"])
                node["host"] = record["host"]
                node["user"] = record["user"]
                chain.append(node)
            return chain

    # ── Campaign Detection ─────────────────────────────────────────────────────

    async def find_related_alerts(
        self, host: str = None, user: str = None, source_ip: str = None
    ) -> List[str]:
        """Find alerts sharing hosts/users/IPs — detects campaign patterns."""
        filters = []
        params: Dict[str, Any] = {}

        if host:
            filters.append("(e)-[:ON_HOST]->(h:Host {name: $host})")
            params["host"] = host
        if user:
            filters.append("(e)-[:BY_USER]->(u:User {name: $user})")
            params["user"] = user

        if not filters:
            return []

        cypher = f"""
        MATCH (a:Alert)-[:CONTAINS]->(e:Event)
        WHERE {" OR ".join(filters)}
        RETURN DISTINCT a.id as alert_id
        LIMIT 50
        """
        async with self._driver.session(database=settings.neo4j.database) as session:
            result = await session.run(cypher, **params)
            alert_ids = [record["alert_id"] async for record in result]
        return alert_ids

    # ── Graph Stats ────────────────────────────────────────────────────────────

    async def get_graph_stats(self) -> Dict[str, int]:
        async with self._driver.session(database=settings.neo4j.database) as session:
            result = await session.run("""
                MATCH (a:Alert) WITH count(a) as alerts
                MATCH (e:Event) WITH alerts, count(e) as events
                MATCH (h:Host)  WITH alerts, events, count(h) as hosts
                MATCH (u:User)  WITH alerts, events, hosts, count(u) as users
                RETURN alerts, events, hosts, users
            """)
            record = await result.single()
            if record:
                return dict(record)
            return {}


# Singleton
neo4j_store = Neo4jStore()
