#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${ROOT_DIR}"

if [[ -f "venv/bin/activate" ]]; then
  # shellcheck disable=SC1091
  source "venv/bin/activate"
fi

ENV_PATH="${ENV_FILE:-${APP_ENV_FILE:-.env}}"
if [[ -f "${ENV_PATH}" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "${ENV_PATH}"
  set +a
fi

mkdir -p data/uploads data/screenshots

find . -type d \( -name "__pycache__" -o -name ".pytest_cache" -o -name ".mypy_cache" -o -name ".ruff_cache" \) -prune -exec rm -rf {} +
find . -type f \( -name "*.pyc" -o -name "*.pyo" \) -delete

if command -v streamlit >/dev/null 2>&1; then
  streamlit cache clear >/dev/null 2>&1 || true
fi

API_HOST_VALUE="${API_HOST:-0.0.0.0}"
API_PORT_VALUE="${API_PORT:-8000}"
STREAMLIT_PORT_VALUE="${STREAMLIT_PORT:-8504}"

uvicorn app.main:app --host "${API_HOST_VALUE}" --port "${API_PORT_VALUE}" &
API_PID=$!

cleanup() {
  if kill -0 "${API_PID}" >/dev/null 2>&1; then
    kill "${API_PID}" >/dev/null 2>&1 || true
  fi
}

trap cleanup EXIT INT TERM

echo "API:      http://127.0.0.1:${API_PORT_VALUE}"
echo "Docs:     http://127.0.0.1:${API_PORT_VALUE}/docs"
echo "Summary:  http://127.0.0.1:${API_PORT_VALUE}/dashboard/summary"
echo "Web app:  http://127.0.0.1:${STREAMLIT_PORT_VALUE}"

python -m streamlit run ui.py --server.port "${STREAMLIT_PORT_VALUE}" --server.address 0.0.0.0
