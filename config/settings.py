"""
Agentic SOC Pipeline — Central Configuration
All settings are pulled from environment variables with safe defaults.
"""

from pydantic_settings import BaseSettings
from pydantic import Field
from functools import lru_cache
from typing import List


class KafkaSettings(BaseSettings):
    bootstrap_servers: str = Field("localhost:9092", env="KAFKA_BOOTSTRAP_SERVERS")
    raw_logs_topic: str = Field("raw-logs", env="KAFKA_RAW_LOGS_TOPIC")
    normalized_topic: str = Field("normalized-events", env="KAFKA_NORMALIZED_TOPIC")
    detection_topic: str = Field("detection-events", env="KAFKA_DETECTION_TOPIC")
    triage_topic: str = Field("triage-events", env="KAFKA_TRIAGE_TOPIC")
    feedback_topic: str = Field("feedback", env="KAFKA_FEEDBACK_TOPIC")
    consumer_group: str = Field("soc-pipeline", env="KAFKA_CONSUMER_GROUP")
    max_poll_records: int = Field(500, env="KAFKA_MAX_POLL_RECORDS")

    class Config:
        env_prefix = "KAFKA_"


class RedisSettings(BaseSettings):
    host: str = Field("localhost", env="REDIS_HOST")
    port: int = Field(6379, env="REDIS_PORT")
    password: str = Field("", env="REDIS_PASSWORD")
    db: int = Field(0, env="REDIS_DB")
    watchlist_ttl: int = Field(86400, env="REDIS_WATCHLIST_TTL")  # 24h
    stream_maxlen: int = Field(10000, env="REDIS_STREAM_MAXLEN")

    class Config:
        env_prefix = "REDIS_"


class Neo4jSettings(BaseSettings):
    uri: str = Field("bolt://localhost:7687", env="NEO4J_URI")
    username: str = Field("neo4j", env="NEO4J_USERNAME")
    password: str = Field("password", env="NEO4J_PASSWORD")
    database: str = Field("neo4j", env="NEO4J_DATABASE")

    class Config:
        env_prefix = "NEO4J_"


class ChromaSettings(BaseSettings):
    host: str = Field("localhost", env="CHROMA_HOST")
    port: int = Field(8000, env="CHROMA_PORT")
    collection_events: str = Field("normalized-events", env="CHROMA_EVENTS_COLLECTION")
    collection_feedback: str = Field("feedback-queue", env="CHROMA_FEEDBACK_COLLECTION")

    class Config:
        env_prefix = "CHROMA_"


class DatabaseSettings(BaseSettings):
    postgres_url: str = Field(
        "postgresql+asyncpg://soc:soc@localhost:5432/socdb",
        env="DATABASE_URL",
    )
    pool_size: int = Field(10, env="DB_POOL_SIZE")
    max_overflow: int = Field(20, env="DB_MAX_OVERFLOW")

    class Config:
        env_prefix = "DB_"


class SIEMSettings(BaseSettings):
    # Splunk
    splunk_host: str = Field("", env="SPLUNK_HOST")
    splunk_port: int = Field(8088, env="SPLUNK_PORT")
    splunk_hec_token: str = Field("", env="SPLUNK_HEC_TOKEN")
    splunk_index: str = Field("main", env="SPLUNK_INDEX")

    # Sentinel
    sentinel_workspace_id: str = Field("", env="SENTINEL_WORKSPACE_ID")
    sentinel_client_id: str = Field("", env="SENTINEL_CLIENT_ID")
    sentinel_client_secret: str = Field("", env="SENTINEL_CLIENT_SECRET")
    sentinel_tenant_id: str = Field("", env="SENTINEL_TENANT_ID")

    # QRadar
    qradar_host: str = Field("", env="QRADAR_HOST")
    qradar_token: str = Field("", env="QRADAR_TOKEN")
    qradar_verify_ssl: bool = Field(False, env="QRADAR_VERIFY_SSL")


class ThreatIntelSettings(BaseSettings):
    virustotal_api_key: str = Field("", env="VT_API_KEY")
    shodan_api_key: str = Field("", env="SHODAN_API_KEY")
    mitre_attack_url: str = Field(
        "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
        env="MITRE_ATTACK_URL",
    )

    class Config:
        env_prefix = ""


class AlertSettings(BaseSettings):
    pagerduty_integration_key: str = Field("", env="PAGERDUTY_KEY")
    slack_webhook_url: str = Field("", env="SLACK_WEBHOOK_URL")

    class Config:
        env_prefix = ""


class PipelineSettings(BaseSettings):
    # Detection thresholds
    detection_ensemble_threshold: int = Field(2, env="DETECTION_THRESHOLD")  # 2-of-3
    anomaly_zscore_threshold: float = Field(3.0, env="ANOMALY_ZSCORE")
    ueba_baseline_window_days: int = Field(30, env="UEBA_BASELINE_DAYS")

    # Triage
    cvss_critical_threshold: float = Field(9.0, env="CVSS_CRITICAL")
    cvss_high_threshold: float = Field(7.0, env="CVSS_HIGH")
    cvss_medium_threshold: float = Field(4.0, env="CVSS_MEDIUM")

    # Correlation
    bead_window_short_min: int = Field(15, env="BEAD_WINDOW_SHORT_MIN")
    bead_window_medium_min: int = Field(60, env="BEAD_WINDOW_MEDIUM_MIN")
    bead_window_long_min: int = Field(1440, env="BEAD_WINDOW_LONG_MIN")  # 24h

    # Response auto-exec
    auto_exec_enabled: bool = Field(False, env="AUTO_EXEC_ENABLED")
    auto_exec_max_severity: str = Field("MEDIUM", env="AUTO_EXEC_MAX_SEVERITY")

    class Config:
        env_prefix = ""


class AppSettings(BaseSettings):
    app_name: str = "Agentic SOC Pipeline"
    version: str = "1.0.0"
    environment: str = Field("development", env="ENVIRONMENT")
    debug: bool = Field(False, env="DEBUG")
    log_level: str = Field("INFO", env="LOG_LEVEL")
    api_host: str = Field("0.0.0.0", env="API_HOST")
    api_port: int = Field(8080, env="API_PORT")
    secret_key: str = Field("changeme-in-production", env="SECRET_KEY")
    allowed_origins: List[str] = Field(["*"], env="ALLOWED_ORIGINS")

    kafka: KafkaSettings = KafkaSettings()
    redis: RedisSettings = RedisSettings()
    neo4j: Neo4jSettings = Neo4jSettings()
    chroma: ChromaSettings = ChromaSettings()
    database: DatabaseSettings = DatabaseSettings()
    siem: SIEMSettings = SIEMSettings()
    threat_intel: ThreatIntelSettings = ThreatIntelSettings()
    alerts: AlertSettings = AlertSettings()
    pipeline: PipelineSettings = PipelineSettings()

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


@lru_cache()
def get_settings() -> AppSettings:
    return AppSettings()


settings = get_settings()
