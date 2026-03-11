.PHONY: help setup infra up down logs test lint format clean

PYTHON := python3
PIP := pip3

help:
	@echo "Agentic SOC Pipeline — Available Commands"
	@echo "=========================================="
	@echo "  make setup        Install Python dependencies"
	@echo "  make infra        Start infrastructure only (Kafka, Redis, Neo4j, ChromaDB)"
	@echo "  make up           Start full stack (infra + pipeline + API)"
	@echo "  make down         Stop all services"
	@echo "  make logs         Tail all service logs"
	@echo "  make api          Run API server only (dev mode)"
	@echo "  make pipeline     Run pipeline worker only (dev mode with mock data)"
	@echo "  make test         Run test suite"
	@echo "  make lint         Run ruff linter"
	@echo "  make format       Auto-format with ruff"
	@echo "  make clean        Remove Docker volumes and cache"

setup:
	$(PIP) install -r requirements.txt
	cp -n .env.example .env || true
	@echo "Setup complete. Edit .env before running."

infra:
	docker compose up -d zookeeper kafka redis neo4j chromadb postgres kafka-ui
	@echo "Infrastructure ready."
	@echo "  Kafka UI:   http://localhost:8085"
	@echo "  Neo4j:      http://localhost:7474 (neo4j/password)"
	@echo "  ChromaDB:   http://localhost:8000"

up:
	docker compose up -d
	@echo "Full stack started."
	@echo "  API:        http://localhost:8080/docs"
	@echo "  Kafka UI:   http://localhost:8085"
	@echo "  Neo4j:      http://localhost:7474"

down:
	docker compose down

logs:
	docker compose logs -f soc-api soc-pipeline

api:
	PYTHONPATH=. uvicorn api.main:app --host 0.0.0.0 --port 8080 --reload

pipeline:
	PYTHONPATH=. $(PYTHON) pipeline.py --mock

test:
	PYTHONPATH=. pytest tests/ -v --tb=short -x

lint:
	ruff check . --select E,F,W --ignore E501

format:
	ruff check . --fix

clean:
	docker compose down -v --remove-orphans
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find . -name "*.pyc" -delete 2>/dev/null || true
	rm -rf .pytest_cache .coverage coverage.xml

# ── Dev helpers ────────────────────────────────────────────────────────────────

kafka-topics:
	docker compose exec kafka kafka-topics --bootstrap-server localhost:9092 --list

kafka-consume:
	@echo "Usage: make kafka-consume TOPIC=raw-logs"
	docker compose exec kafka kafka-console-consumer \
	  --bootstrap-server localhost:9092 \
	  --topic $(TOPIC) --from-beginning --max-messages 10

neo4j-clear:
	docker compose exec neo4j cypher-shell -u neo4j -p password "MATCH (n) DETACH DELETE n"
	@echo "Neo4j cleared."
