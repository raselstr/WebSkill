#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$APP_DIR"

echo "=== AegisWeb Control Center — Server Deployment ==="

command -v docker >/dev/null 2>&1 || { echo "Docker belum terpasang di server." >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "Docker Compose v2 belum tersedia di server." >&2; exit 1; }

if ! docker network inspect production_network >/dev/null 2>&1; then
  echo "Membuat Docker network production_network..."
  docker network create production_network
fi

if [ ! -f .env ]; then
  cp .env.example .env
  MASTER_KEY="$(openssl rand -hex 32)"
  sed -i "s|^AEGIS_MASTER_KEY=.*|AEGIS_MASTER_KEY=${MASTER_KEY}|" .env
  sed -i "s|^COOKIE_SECURE=.*|COOKIE_SECURE=true|" .env
  chmod 600 .env
  echo ".env dibuat dengan AEGIS_MASTER_KEY acak (chmod 600)."
  echo "Silakan lengkapi PG_DEFAULT_PASSWORD / REDIS_DEFAULT_PASSWORD di .env jika diperlukan."
fi

if ! grep -q '^AEGIS_PG_PASSWORD=[a-fA-F0-9]\{32,\}$' .env; then
  DB_PASSWORD="$(openssl rand -hex 32)"
  if grep -q '^AEGIS_PG_PASSWORD=' .env; then
    sed -i "s|^AEGIS_PG_PASSWORD=.*|AEGIS_PG_PASSWORD=${DB_PASSWORD}|" .env
  else
    echo "AEGIS_PG_PASSWORD=${DB_PASSWORD}" >> .env
  fi
  chmod 600 .env
  echo "Password PostgreSQL AegisWeb dibuat/disimpan di .env (tidak masuk Git)."
fi

echo "Menghentikan AegisWeb sebentar agar migrasi data lama konsisten..."
docker compose stop aegisweb
docker compose up -d aegisweb-db
docker compose build aegisweb
docker compose run --rm --no-deps aegisweb node scripts/migrate-sqlite-to-postgres.js
docker compose up -d --force-recreate aegisweb

echo "Menunggu health check AegisWeb..."
for attempt in $(seq 1 30); do
  if docker compose exec -T aegisweb node -e "fetch('http://127.0.0.1:8443/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))" >/dev/null 2>&1; then
    break
  fi
  if [ "$attempt" -eq 30 ]; then
    echo "AegisWeb belum sehat. Periksa dengan: docker compose logs --tail=100 aegisweb" >&2
    exit 1
  fi
  sleep 1
done

echo ""
echo "AegisWeb berjalan di 127.0.0.1:8443 (terhubung ke production_network)."
echo "Langkah disarankan di Nginx Proxy Manager (NPM):"
echo "  1. Buat Proxy Host baru (mis. monitor.domainanda.com)"
echo "  2. Forward Hostname: aegisweb | Forward Port: 8443"
echo "  3. Aktifkan SSL Let's Encrypt + Force SSL + HTTP/2 + HSTS"
echo "  4. Buka dashboard dan selesaikan Setup Admin Awal + aktifkan 2FA TOTP."
echo "Akses langsung di server: http://127.0.0.1:8443/healthz"
