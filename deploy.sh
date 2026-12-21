#!/usr/bin/env bash
set -Eeuo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$APP_DIR"

say() { printf '%s\n' "$*"; }
fail() { say "GAGAL: $*" >&2; exit 1; }

ssh_deploy() {
  local ssh_config="${DEPLOY_SSH_CONFIG:-${HOME}/.ssh/config}"
  if [[ -f "$ssh_config" ]]; then
    command ssh -F "$ssh_config" "$@"
  else
    command ssh "$@"
  fi
}

env_value() {
  sed -n "s/^$1=//p" .env | tail -n 1
}

set_env_value() {
  node -e '
    const fs = require("node:fs");
    const [file, key, value] = process.argv.slice(1);
    const lines = fs.readFileSync(file, "utf8").split(/\r?\n/);
    let found = false;
    const updated = lines.map((line) => {
      if (line.startsWith(`${key}=`)) { found = true; return `${key}=${value}`; }
      return line;
    });
    if (!found) updated.push(`${key}=${value}`);
    fs.writeFileSync(file, updated.filter((line, i) => i < updated.length - 1 || line !== "").join("\n") + "\n");
  ' .env "$1" "$2"
}

make_env() {
  if [[ ! -f .env ]]; then
    command -v openssl >/dev/null 2>&1 || fail "openssl belum tersedia; pasang openssl lalu ulangi."
    cp .env.example .env
    local key
    key="$(openssl rand -hex 32)"
    sed -i.bak "s|^AEGIS_MASTER_KEY=.*|AEGIS_MASTER_KEY=${key}|" .env
    rm -f .env.bak
    chmod 600 .env
    say "File .env dan kunci enkripsi lokal sudah dibuat. Simpan .env dengan aman."
  fi
  local db_password
  db_password="$(env_value AEGIS_PG_PASSWORD)"
  if [[ -z "$db_password" ]]; then
    command -v openssl >/dev/null 2>&1 || fail "openssl belum tersedia untuk membuat password PostgreSQL."
    db_password="$(openssl rand -hex 32)"
    set_env_value AEGIS_PG_PASSWORD "$db_password"
    chmod 600 .env
    say "Password PostgreSQL khusus AegisWeb dibuat otomatis dan disimpan di .env."
  fi
  [[ "$db_password" =~ ^[a-fA-F0-9]{32,}$ ]] || fail "AEGIS_PG_PASSWORD harus hex (contoh: openssl rand -hex 32), agar URL koneksi PostgreSQL aman."
}

health_check() {
  local url="http://127.0.0.1:${PORT}/healthz"
  local i
  for i in {1..30}; do
    if node -e 'fetch(process.argv[1]).then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))' "$url"; then
      say "AegisWeb siap: http://127.0.0.1:${PORT}"
      return 0
    fi
    sleep 1
  done
  fail "Web belum menjawab di $url. Lihat logs/deploy-local.log untuk penyebabnya."
}

run_local() {
  command -v node >/dev/null 2>&1 || fail "Node.js 22.5 atau lebih baru harus dipasang."
  node -e 'const [a,b]=process.versions.node.split(".").map(Number); if(a<22 || (a===22 && b<5)) process.exit(1)' || fail "Versi Node.js harus 22.5 atau lebih baru."
  command -v npm >/dev/null 2>&1 || fail "npm belum tersedia."
  command -v docker >/dev/null 2>&1 || fail "Docker diperlukan untuk menjalankan PostgreSQL lokal."
  docker compose version >/dev/null 2>&1 || fail "Docker Compose v2 belum tersedia."
  make_env
  PORT="${PORT:-$(sed -n 's/^PORT=//p' .env | tail -n 1)}"
  PORT="${PORT:-8443}"
  [[ "$PORT" =~ ^[0-9]{1,5}$ ]] && ((PORT >= 1 && PORT <= 65535)) || fail "PORT di .env harus berupa angka 1 sampai 65535."
  if [[ ! -d node_modules ]]; then
    say "Memasang dependensi..."
    npm ci
  fi

  if ! docker network inspect production_network >/dev/null 2>&1; then
    docker network create production_network >/dev/null || fail "Tidak dapat menyiapkan network Docker lokal."
  fi
  say "Menyalakan PostgreSQL lokal..."
  docker compose up -d aegisweb-db
  local db_ready=0
  for _ in {1..40}; do
    if docker compose exec -T aegisweb-db sh -c 'pg_isready -U "$POSTGRES_USER" -d "$POSTGRES_DB"' >/dev/null 2>&1; then
      db_ready=1
      break
    fi
    sleep 1
  done
  [[ "$db_ready" -eq 1 ]] || fail "PostgreSQL belum siap. Lihat: docker compose logs --tail=100 aegisweb-db"
  local db_user db_name db_port db_password database_url
  db_user="$(env_value AEGIS_PG_USER)"; db_user="${db_user:-aegisweb}"
  db_name="$(env_value AEGIS_PG_DATABASE)"; db_name="${db_name:-aegisweb}"
  db_port="$(env_value AEGIS_PG_LOCAL_PORT)"; db_port="${db_port:-55432}"
  db_password="$(env_value AEGIS_PG_PASSWORD)"
  [[ "$db_user" =~ ^[a-zA-Z0-9_]+$ && "$db_name" =~ ^[a-zA-Z0-9_]+$ ]] || fail "Nama user/database PostgreSQL hanya boleh berisi huruf, angka, dan garis bawah."
  [[ "$db_port" =~ ^[0-9]{1,5}$ ]] && ((db_port >= 1 && db_port <= 65535)) || fail "AEGIS_PG_LOCAL_PORT tidak valid."
  database_url="postgresql://${db_user}:${db_password}@127.0.0.1:${db_port}/${db_name}"
  set_env_value AEGIS_DATABASE_URL "$database_url"
  chmod 600 .env

  mkdir -p logs data
  local pid_file="$APP_DIR/data/aegisweb-local.pid"
  if [[ -f "$pid_file" ]]; then
    local old_pid
    old_pid="$(cat "$pid_file")"
    if [[ "$old_pid" =~ ^[0-9]+$ ]] && kill -0 "$old_pid" 2>/dev/null; then
      say "Menghentikan AegisWeb lokal untuk menerapkan kode terbaru..."
      kill -TERM "$old_pid"
      for _ in {1..15}; do
        kill -0 "$old_pid" 2>/dev/null || break
        sleep 1
      done
    fi
    rm -f "$pid_file"
  elif node -e 'fetch(process.argv[1]).then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))' "http://127.0.0.1:${PORT}/healthz"; then
    fail "Port ${PORT} dipakai AegisWeb/proses lain tanpa PID deploy.sh. Hentikan proses itu dahulu agar pembaruan aman."
  fi

  if node -e 'fetch(process.argv[1]).then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))' "http://127.0.0.1:${PORT}/healthz"; then
    fail "Proses lokal lama belum berhenti; tidak menjalankan migrasi saat aplikasi masih aktif."
  fi

  say "Memeriksa dan memindahkan data SQLite lama ke PostgreSQL bila tersedia..."
  AEGIS_DATABASE_URL="$database_url" node scripts/migrate-sqlite-to-postgres.js

  say "Menyalakan AegisWeb langsung di PC ini (tanpa Docker, commit, atau push)..."
  nohup env NODE_ENV=development HOST=127.0.0.1 COOKIE_SECURE=false TRUST_PROXY=false PORT="$PORT" AEGIS_DATABASE_URL="$database_url" node src/server.js >logs/deploy-local.log 2>&1 &
  echo "$!" > data/aegisweb-local.pid
  health_check
  say "Log: $APP_DIR/logs/deploy-local.log"
  say "Untuk menghentikan: kill \"\$(cat data/aegisweb-local.pid)\""
}

deploy_full() {
  command -v git >/dev/null 2>&1 || fail "Git belum tersedia."
  command -v ssh >/dev/null 2>&1 || fail "SSH client belum tersedia."
  [[ -f .deploy.env ]] || fail "Buat .deploy.env dari .deploy.env.example, lalu isi DEPLOY_SSH_TARGET dan DEPLOY_REMOTE_DIR."
  # shellcheck disable=SC1091
  source .deploy.env
  [[ -n "${DEPLOY_SSH_TARGET:-}" ]] || fail "DEPLOY_SSH_TARGET belum diisi dalam .deploy.env."
  [[ -n "${DEPLOY_REMOTE_DIR:-}" ]] || fail "DEPLOY_REMOTE_DIR belum diisi dalam .deploy.env."
  [[ "$DEPLOY_SSH_TARGET" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.@:-]*$ ]] || fail "DEPLOY_SSH_TARGET harus berupa user@host atau nama host SSH tanpa spasi."
  git remote get-url origin >/dev/null 2>&1 || fail "Remote Git 'origin' belum disetel. Tambahkan URL repository GitHub terlebih dahulu."
  local branch
  branch="$(git symbolic-ref --quiet --short HEAD)" || fail "Checkout branch dahulu; posisi Git saat ini detached."
  [[ "$branch" =~ ^[a-zA-Z0-9_][a-zA-Z0-9._/-]*$ ]] || fail "Nama branch berisi karakter yang tidak didukung skrip deploy."
  [[ "$DEPLOY_REMOTE_DIR" =~ ^[a-zA-Z0-9_./-]+$ ]] || fail "DEPLOY_REMOTE_DIR hanya boleh berisi huruf, angka, titik, garis miring, garis bawah, dan tanda hubung."

  say "Memeriksa koneksi ke server ${DEPLOY_SSH_TARGET}..."
  ssh_deploy -o BatchMode=yes -o ConnectTimeout=8 "$DEPLOY_SSH_TARGET" \
    "test -d '$DEPLOY_REMOTE_DIR/.git' && git -C '$DEPLOY_REMOTE_DIR' remote get-url origin >/dev/null && docker compose version >/dev/null" \
    || fail "SSH, folder repository, remote Git, atau Docker Compose di server belum siap. Belum ada commit/push yang dilakukan."

  say "Mengambil perubahan terbaru dari GitHub ke PC ini..."
  git pull --ff-only origin "$branch" || fail "Pull GitHub gagal atau branch lokal dan GitHub bercabang. Selesaikan sinkronisasi Git dahulu; belum ada commit/push deploy yang dilakukan."

  git add -A
  if ! git diff --cached --quiet; then
    git commit -m "Deploy AegisWeb $(date '+%Y-%m-%d %H:%M:%S %z')"
  else
    say "Tidak ada perubahan baru untuk di-commit."
  fi

  say "Mengirim branch $branch ke GitHub..."
  git push -u origin "$branch"

  local remote_command quoted
  remote_command="cd '$DEPLOY_REMOTE_DIR' && git fetch origin '$branch' && git checkout '$branch' && git pull --ff-only origin '$branch' && bash scripts/deploy-server.sh"
  quoted="'${remote_command//\'/\'\\\'\'}'"
  say "Membangun ulang layanan AegisWeb di Docker server..."
  ssh_deploy -o BatchMode=yes -o ConnectTimeout=8 "$DEPLOY_SSH_TARGET" "bash -lc $quoted"
  say "Deploy selesai. Alamat web mengikuti domain/proxy yang sudah dikonfigurasi pada server."
}

case "${1:-}" in
  --local)
    [[ $# -eq 1 ]] || fail "Gunakan: ./deploy.sh --local"
    run_local
    ;;
  "")
    [[ $# -eq 0 ]] || fail "Pilihan tidak dikenal: $1"
    deploy_full
    ;;
  *)
    fail "Pilihan tidak dikenal: $1. Gunakan tanpa argumen untuk GitHub + server, atau --local untuk PC ini saja."
    ;;
esac
