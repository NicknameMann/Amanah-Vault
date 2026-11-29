#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then
  exec bash "$0" "$@"
fi
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="$ROOT_DIR/backend"
FRONTEND_DIR="$ROOT_DIR/frontend"

if [ ! -d "$BACKEND_DIR/venv" ]; then
  echo "[1/3] Membuat virtual environment & menginstal dependensi backend..."
  python3 -m venv "$BACKEND_DIR/venv"
  "$BACKEND_DIR/venv/bin/pip" install -r "$BACKEND_DIR/requirements.txt"
fi

if [ ! -d "$FRONTEND_DIR/node_modules" ]; then
  echo "[2/3] Menginstal dependensi frontend..."
  npm --prefix "$FRONTEND_DIR" install
fi

cleanup() {
  echo ""
  echo "Menghentikan backend dan frontend..."
  kill "${BACKEND_PID:-}" "${FRONTEND_PID:-}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "[3/3] Menjalankan AMANAH Vault..."
echo "  Backend  : http://127.0.0.1:8000 (Docs: http://127.0.0.1:8000/docs)"
echo "  Frontend : lihat URL Local dari Vite di bawah (bawaan http://localhost:5173)"
echo "Tekan Ctrl+C untuk menghentikan kedua server."

(
  cd "$BACKEND_DIR"
  ENVIRONMENT=development exec "$BACKEND_DIR/venv/bin/uvicorn" app.main:app --reload --port 8000
) &
BACKEND_PID=$!

(
  cd "$FRONTEND_DIR"
  exec npm run dev
) &
FRONTEND_PID=$!

wait "$BACKEND_PID" "$FRONTEND_PID"
