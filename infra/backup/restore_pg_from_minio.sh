#!/usr/bin/env bash
# Decrypt & Restore PostgreSQL from MinIO + Measure Actual RTO (seconds)
set -euo pipefail

BACKUP_OBJECT="${1:?Usage: $0 <dlp_pg_TIMESTAMP.sql.gz.enc>}"
PASSPHRASE="${BACKUP_ENCRYPTION_PASSPHRASE:?Set BACKUP_ENCRYPTION_PASSPHRASE}"
PG_CONTAINER="${PG_CONTAINER:-dlp_postgres}"
PG_USER="${POSTGRES_USER:-dlp_admin}"
PG_DB="${POSTGRES_DB:-dlp_db}"
LOCAL_TMP="/tmp/${BACKUP_OBJECT}"

START_TS=$(date +%s)
echo "[Restore] Downloading dlp-backups/${BACKUP_OBJECT} from MinIO..."
docker run --rm --network dlp_btl_2026_dlp_internal \
  -v /tmp:/restore \
  --entrypoint /bin/sh quay.io/minio/mc:latest -c "
    mc alias set local http://minio:9000 '${MINIO_ROOT_USER:-dlpminioadmin}' '${MINIO_ROOT_PASSWORD:-ChangeMeStrongMinioPass2026!}' &&
    mc cp 'local/dlp-backups/${BACKUP_OBJECT}' '/restore/${BACKUP_OBJECT}'
  "

echo "[Restore] Decrypting and restoring into ${PG_DB}..."
openssl enc -d -aes-256-cbc -pbkdf2 -iter 100000 -pass pass:"$PASSPHRASE" -in "$LOCAL_TMP" \
  | gunzip \
  | docker exec -i "$PG_CONTAINER" psql -U "$PG_USER" -d "$PG_DB" >/dev/null

rm -f "$LOCAL_TMP"
END_TS=$(date +%s)
RTO=$((END_TS - START_TS))
echo "[Restore] SUCCESS! Measured Recovery Time Objective (RTO): ${RTO} seconds."
