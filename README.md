# 🛡️ Agentic SOC Pipeline

Production-grade, event-driven Security Operations Center pipeline built with async Python.  
9 pipeline layers. 6 specialised agents. Full Kafka/Redis/Neo4j/ChromaDB integration.

---

## Architecture

```
[SIEM Sources] → Ingester → Normalizer → Detection Agent → Triage Agent
    → Correlation Engine (Bead Memory) → Investigation Agent
    → Response Agent → [Auto-execute | HITL Queue]
    → Compliance Engine (CERT-In / DPDP)
    → Feedback Loop → SLM Retraining
```

| Layer | Component | Tech |
|---|---|---|
| 1 | Log Ingestion | Kafka, Redis streams, rate limiter |
| 2 | Normalization | ECS 8.x + OCSF, GeoIP, CMDB, TI enrichment |
| 3 | **Detection Agent** | 3-branch ensemble (Signature / Anomaly / UEBA) |
| 4 | **Triage Agent** | CVSS + asset criticality + MITRE context scoring |
| 5 | Bead Memory Correlation | Neo4j attack chains, sliding time windows |
| 6 | Investigation Agent | IOC extraction (VT + Shodan), blast radius, timeline |
| 7 | Response Agent | 4 typed playbooks (EDR / IAM / Firewall / DLP) |
| 8 | HITL Governance | Redis queue, analyst approval API |
| 9 | Compliance Engine | CERT-In 6h rule, DPDP Act 2023 |

---

## Quick Start

### Local Development (with mock data)

```bash
# 1. Start infrastructure
make infra

# 2. Install deps + copy env
make setup

# 3. Run API server
make api

# 4. Run pipeline (uses mock log generator)
make pipeline
```

### Full Docker Stack

```bash
make up
# API:      http://localhost:8080/docs
# Kafka UI: http://localhost:8085
# Neo4j:    http://localhost:7474  (neo4j / password)
```

---

## Configuration

Copy `.env.example` to `.env` and configure:

```bash
cp .env.example .env
```

**Key settings:**

| Variable | Default | Description |
|---|---|---|
| `AUTO_EXEC_ENABLED` | `false` | Allow pipeline to auto-execute playbooks |
| `AUTO_EXEC_MAX_SEVERITY` | `LOW` | Max severity for auto-execution |
| `DETECTION_THRESHOLD` | `2` | Votes required for ensemble detection (2-of-3) |
| `ANOMALY_ZSCORE` | `3.0` | Z-score threshold for statistical anomalies |
| `SPLUNK_HOST` | — | Enable Splunk HEC connector |
| `SENTINEL_WORKSPACE_ID` | — | Enable Microsoft Sentinel connector |
| `QRADAR_HOST` | — | Enable IBM QRadar connector |
| `VT_API_KEY` | — | VirusTotal enrichment |
| `SHODAN_API_KEY` | — | Shodan enrichment |

---

## API Reference

After starting, visit: `http://localhost:8080/docs`

| Endpoint | Description |
|---|---|
| `GET /health` | Health check |
| `GET /api/v1/pipeline/status` | Pipeline + infra status |
| `GET /api/v1/metrics/dashboard` | Live SOC metrics |
| `GET /api/v1/alerts/stats` | Detection/triage stats |
| `GET /api/v1/hitl/queue/length` | HITL queue depth |
| `GET /api/v1/hitl/queue/next` | Pop next HITL request |
| `POST /api/v1/hitl/queue/{id}/decide` | Submit analyst decision |
| `GET /api/v1/incidents/attack-graph/{id}` | Neo4j attack chain |

---

## Testing

```bash
make test
```

Coverage includes:
- ECS mapping for all event types
- Signature / Anomaly / UEBA detection branches
- Ensemble voting thresholds
- Triage severity classification + routing
- Bead Memory campaign detection
- Playbook execution
- Compliance trigger rules (CERT-In, DPDP)

---

## Kafka Topics

| Topic | Producer | Consumer |
|---|---|---|
| `raw-logs` | Ingester | Normalizer |
| `normalized-events` | Normalizer | Detection Agent |
| `detection-events` | Detection Agent | Triage Agent |
| `triage-events` | Triage Agent | Correlation Engine |
| `correlated-alerts` | Correlation Engine | Investigation Agent |
| `investigation-reports` | Investigation Agent | Response Agent |
| `incidents` | Response Agent | Compliance Engine |
| `feedback` | Analyst / FP handler | Retraining Queue |

---

## Project Structure

```
agentic-soc-pipeline/
├── config/
│   ├── settings.py          # Pydantic settings (env-based)
│   ├── models.py            # All shared data models
│   └── logger.py            # Structured logging (structlog)
├── ingestion/
│   ├── ingester.py          # Log ingester + rate limiter
│   ├── kafka_client.py      # Async Kafka producer/consumer
│   └── siem_connectors/
│       └── connectors.py    # Splunk / Sentinel / QRadar / Syslog
├── normalization/
│   └── normalizer.py        # ECS+OCSF mapper + enrichment engine
├── agents/
│   ├── detection/           # Detection Agent (3-branch ensemble)
│   ├── triage/              # Triage Agent (CVSS scoring)
│   ├── correlation/         # Bead Memory + time-window correlator
│   ├── investigation/       # IOC extraction, blast radius, timeline
│   └── response/            # Playbooks: EDR/IAM/Firewall/DLP
├── memory/
│   ├── redis_store.py       # Short-term cache, watchlist, HITL queue
│   ├── neo4j_store.py       # Attack graph persistence
│   └── chroma_store.py      # Vector memory (events + feedback)
├── compliance/
│   └── compliance_engine.py # CERT-In / DPDP / ISO 27001
├── api/
│   ├── main.py              # FastAPI app + lifespan
│   └── routes/              # alerts / incidents / hitl / metrics / pipeline
├── tests/
│   └── test_pipeline.py     # Full test suite
├── pipeline.py              # Orchestrator (runs all agents)
├── docker-compose.yml       # Full stack
├── docker/Dockerfile        # Container image
├── Makefile                 # Dev commands
└── .env.example             # Config reference
```

---

## Roadmap

- [ ] Forensics Agent (SLM-500M, deep forensics)
- [ ] Analyst Dashboard (React / cyberpunk UI)
- [ ] Per-agent INT8 quantized SLM weights
- [ ] OCSF full schema validation
- [ ] Multi-tenancy support
- [ ] Elasticsearch sink for log archive
- [ ] SOAR integration (Palo Alto XSOAR)

---

## License

MIT — EY AI for Cyber Team
