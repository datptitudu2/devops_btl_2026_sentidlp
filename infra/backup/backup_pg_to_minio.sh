#!/usr/bin/env bash
# Encrypted PostgreSQL Backup -> MinIO Object Storage (DevOps Backup & DR)
set -euo pipefail

TIMESTAMP=$(date -u +"%Y%m%dT%H%M%SZ")
BACKUP_FILE="/tmp/dlp_pg_${TIMESTAMP}.sql.gz.enc"
PASSPHRASE="${BACKUP_ENCRYPTION_PASSPHRASE:?Set BACKUP_ENCRYPTION_PASSPHRASE}"
PG_CONTAINER="${PG_CONTAINER:-dlp_postgres}"
PG_USER="${POSTGRES_USER:-dlp_admin}"
PG_DB="${POSTGRES_DB:-dlp_db}"

echo "[Backup] Dumping & AES-256-CBC encrypting ${PG_DB}..."
docker exec "$PG_CONTAINER" pg_dump -U "$PG_USER" -d "$PG_DB" --clean --if-exists \
  | gzip -9 \
  | openssl enc -aes-256-cbc -pbkdf2 -iter 100000 -salt -pass pass:"$PASSPHRASE" -out "$BACKUP_FILE"

echo "[Backup] Uploading ${BACKUP_FILE} to MinIO bucket 'dlp-backups'..."
docker run --rm --network dlp_btl_2026_dlp_internal \
  -v /tmp:/backup:ro \
  --entrypoint /bin/sh quay.io/minio/mc:latest -c "
    mc alias set local http://minio:9000 '${MINIO_ROOT_USER:-dlpminioadmin}' '${MINIO_ROOT_PASSWORD:-ChangeMeStrongMinioPass2026!}' &&
    mc mb --ignore-existing local/dlp-backups &&
    mc cp '/backup/$(basename "$BACKUP_FILE")' 'local/dlp-backups/$(basename "$BACKUP_FILE")'
  "

rm -f "$BACKUP_FILE"
echo "[Backup] SUCCESS: dlp-backups/$(basename "$BACKUP_FILE")"
