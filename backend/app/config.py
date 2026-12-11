import os
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # Node & distributed identity
    NODE_ID: str = os.getenv("NODE_ID", "dlp-gw-1")
    APP_ENV: str = os.getenv("APP_ENV", "production")

    # Database (PostgreSQL + pgvector)
    DATABASE_URL: str = "postgresql+psycopg2://dlp_admin:ChangeMeStrongPgPass!@postgres:5432/dlp_db"

    # Redis (Streams, PubSub, Distributed Rate-Limit)
    REDIS_URL: str = "redis://:ChangeMeStrongRedisPass!@redis:6379/0"
    DLP_STREAM_KEY: str = "dlp:inspect:stream"
    DLP_CONSUMER_GROUP: str = "dlp-ai-workers"
    DLP_DLQ_STREAM_KEY: str = "dlp:inspect:dlq"
    POLICY_PUBSUB_CHANNEL: str = "dlp:policy:updates"
    MAX_WORKER_RETRIES: int = 3

    # RabbitMQ (AMQP 0-9-1 Persistent Message Broker — Distributed Systems Ch. 4.3.4)
    RABBITMQ_URL: str = "amqp://dlp_mq:ChangeMeStrongMqPass2026!@rabbitmq:5672/%2F"
    RABBITMQ_EXCHANGE: str = "dlp.exchange"
    RABBITMQ_QUEUE: str = "dlp.ai.inspect.queue"
    RABBITMQ_ROUTING_KEY: str = "dlp.inspect"
    RABBITMQ_DLX: str = "dlp.dlx"
    RABBITMQ_DLQ: str = "dlp.ai.dlq"

    # Ollama (On-premise AI Inference Node)
    OLLAMA_BASE_URL: str = "http://host.docker.internal:11435"
    OLLAMA_CHAT_MODEL: str = "qwen2.5:3b"
    OLLAMA_EMBED_MODEL: str = "nomic-embed-text"
    OLLAMA_TIMEOUT_SECONDS: float = 25.0
    AI_ENABLED: bool = True

    # MinIO (Quarantine & Evidence Storage)
    MINIO_ENDPOINT: str = "minio:9000"
    MINIO_ACCESS_KEY: str = "dlpminioadmin"
    MINIO_SECRET_KEY: str = "ChangeMeStrongMinioPass!"
    MINIO_BUCKET: str = "dlp-quarantine"
    MINIO_SECURE: bool = False

    # Security & Auth
    JWT_SECRET_KEY: str = "change-this-jwt-secret-in-production-min-32-chars!"
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = 120
    FIELD_ENCRYPTION_KEY: str = ""  # Optional 32-byte base64 key; derived from JWT_SECRET if empty

    # Guardrail & Rate-Limit Policies
    RATE_LIMIT_REQUESTS: int = 60
    RATE_LIMIT_WINDOW_SECONDS: int = 60
    AUTOBAN_VIOLATION_THRESHOLD: int = 3
    AUTOBAN_WINDOW_SECONDS: int = 300
    AUTOBAN_DURATION_SECONDS: int = 600
    MAX_INPUT_CHARS: int = 15000

    class Config:
        env_file = ".env"
        extra = "ignore"


settings = Settings()
