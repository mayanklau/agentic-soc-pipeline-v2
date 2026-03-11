"""
Kafka producer/consumer — async wrappers around aiokafka.
All pipeline stages communicate through typed Kafka topics.
"""

import json
from typing import Any, AsyncIterator, Callable, Dict, Optional, Type

from aiokafka import AIOKafkaConsumer, AIOKafkaProducer
from aiokafka.errors import KafkaConnectionError
from pydantic import BaseModel

from config.logger import get_logger
from config.settings import settings

logger = get_logger(__name__)


class KafkaProducer:
    def __init__(self):
        self._producer: Optional[AIOKafkaProducer] = None

    async def start(self) -> None:
        self._producer = AIOKafkaProducer(
            bootstrap_servers=settings.kafka.bootstrap_servers,
            value_serializer=lambda v: json.dumps(v).encode("utf-8"),
            compression_type="gzip",
            enable_idempotence=True,
            acks="all",
        )
        await self._producer.start()
        logger.info("kafka.producer.started")

    async def stop(self) -> None:
        if self._producer:
            await self._producer.stop()

    async def send(self, topic: str, value: Dict[str, Any], key: Optional[str] = None) -> None:
        if not self._producer:
            raise RuntimeError("KafkaProducer not started")
        key_bytes = key.encode("utf-8") if key else None
        await self._producer.send_and_wait(topic, value=value, key=key_bytes)

    async def send_model(self, topic: str, model: BaseModel, key: Optional[str] = None) -> None:
        await self.send(topic, model.model_dump(mode="json"), key=key)


class KafkaConsumer:
    def __init__(
        self,
        topics: list[str],
        group_id: Optional[str] = None,
        auto_offset_reset: str = "earliest",
    ):
        self._topics = topics
        self._group_id = group_id or settings.kafka.consumer_group
        self._consumer: Optional[AIOKafkaConsumer] = None
        self._auto_offset_reset = auto_offset_reset

    async def start(self) -> None:
        self._consumer = AIOKafkaConsumer(
            *self._topics,
            bootstrap_servers=settings.kafka.bootstrap_servers,
            group_id=self._group_id,
            value_deserializer=lambda v: json.loads(v.decode("utf-8")),
            auto_offset_reset=self._auto_offset_reset,
            enable_auto_commit=True,
            max_poll_records=settings.kafka.max_poll_records,
        )
        await self._consumer.start()
        logger.info("kafka.consumer.started", topics=self._topics, group=self._group_id)

    async def stop(self) -> None:
        if self._consumer:
            await self._consumer.stop()

    async def consume(self, schema: Optional[Type[BaseModel]] = None) -> AsyncIterator[Any]:
        """Yields parsed messages, optionally validated against a Pydantic model."""
        if not self._consumer:
            raise RuntimeError("KafkaConsumer not started")
        async for msg in self._consumer:
            try:
                if schema:
                    yield schema.model_validate(msg.value)
                else:
                    yield msg.value
            except Exception as e:
                logger.error("kafka.parse_error", error=str(e), topic=msg.topic)
                continue

    async def consume_batch(
        self, schema: Optional[Type[BaseModel]] = None, timeout_ms: int = 1000
    ) -> list:
        if not self._consumer:
            raise RuntimeError("KafkaConsumer not started")
        records = await self._consumer.getmany(timeout_ms=timeout_ms, max_records=100)
        results = []
        for _tp, messages in records.items():
            for msg in messages:
                try:
                    if schema:
                        results.append(schema.model_validate(msg.value))
                    else:
                        results.append(msg.value)
                except Exception as e:
                    logger.error("kafka.batch_parse_error", error=str(e))
        return results


# Singleton producer
kafka_producer = KafkaProducer()
