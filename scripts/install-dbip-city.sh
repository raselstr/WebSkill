#!/usr/bin/env bash
set -Eeuo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
CONTAINER_CANDIDATE="/tmp/.dbip-city-lite.candidate.mmdb"

cleanup() {
  docker exec aegisweb rm -f "$CONTAINER_CANDIDATE" >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

RELEASE="$(date -u +%Y-%m)"
ARCHIVE="$TMP_DIR/dbip-city-lite-${RELEASE}.mmdb.gz"
CANDIDATE="$TMP_DIR/dbip-city-lite.mmdb"
DOWNLOAD_URL="https://download.db-ip.com/free/dbip-city-lite-${RELEASE}.mmdb.gz"

printf 'Mengunduh DB-IP Lite City edisi %s melalui HTTPS...\n' "$RELEASE"
curl --fail --location --silent --show-error "$DOWNLOAD_URL" --output "$ARCHIVE"
gzip -t "$ARCHIVE"
gzip -dc "$ARCHIVE" > "$CANDIDATE"
[[ -s "$CANDIDATE" ]] || { printf 'Berkas MMDB kosong.\n' >&2; exit 1; }
chmod 644 "$CANDIDATE"

docker cp "$CANDIDATE" "aegisweb:$CONTAINER_CANDIDATE"
docker exec aegisweb node --input-type=module -e \
  'import maxmind from "maxmind"; const db = await maxmind.open(process.argv[1]); const sample = db.get("8.8.8.8"); if (!sample || !sample.country || !sample.location) process.exit(1); console.log(`MMDB valid; sampel negara: ${sample.country.names?.en || sample.country.iso_code || "tersedia"}`);' \
  "$CONTAINER_CANDIDATE"
docker cp "$CANDIDATE" aegisweb:/app/data/dbip-city-lite.mmdb
docker run --rm --volume "$APP_DIR/data:/geoip" --entrypoint chmod node:24-alpine 644 /geoip/dbip-city-lite.mmdb

printf 'DB-IP Lite City terpasang. Memuat ulang AegisWeb agar database dimuat...\n'
docker compose -f "$APP_DIR/docker-compose.yml" up -d --force-recreate aegisweb
printf 'Selesai. Container AI terpisah tidak disentuh.\n'
