import io
import json
from datetime import datetime, timezone
from typing import Optional

from minio import Minio

from app.config import settings


class QuarantineStorage:
    """Stores quarantined files and incident forensic evidence in MinIO Object Storage."""

    def __init__(self) -> None:
        self.client = Minio(
            settings.MINIO_ENDPOINT,
            access_key=settings.MINIO_ACCESS_KEY,
            secret_key=settings.MINIO_SECRET_KEY,
            secure=settings.MINIO_SECURE,
        )

    def ensure_bucket(self) -> bool:
        try:
            if not self.client.bucket_exists(settings.MINIO_BUCKET):
                self.client.make_bucket(settings.MINIO_BUCKET)
            return True
        except Exception:
            return False

    def store_quarantine_evidence(self, event_id: str, metadata: dict, content: bytes) -> Optional[str]:
        try:
            self.ensure_bucket()
            date_prefix = datetime.now(timezone.utc).strftime("%Y/%m/%d")
            obj_name = f"quarantine/{date_prefix}/{event_id}.json"
            envelope = json.dumps(
                {
                    "event_id": event_id,
                    "metadata": metadata,
                    "content_utf8_preview": content[:8000].decode("utf-8", errors="replace"),
                },
                ensure_ascii=False,
                indent=2,
            ).encode("utf-8")
            self.client.put_object(
                settings.MINIO_BUCKET,
                obj_name,
                io.BytesIO(envelope),
                length=len(envelope),
                content_type="application/json",
            )
            return obj_name
        except Exception:
            return None
