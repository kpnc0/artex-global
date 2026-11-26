#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

GOAL="${1:-Find IDOR, unprotected admin endpoints, and auth flaws on http://acme.local:8080}"
TASK_NAME="${ARTEX_TASK_NAME:-Visual Demo Audit}"
DATA_DIR="${ARTEX_DATA_DIR:-$ROOT_DIR/data/demo}"
ADMIN_PASS="${ARTEX_ADMIN_PASSWORD:-Orchestrate123!}"

pick_free_port() {
    python3 -c '
import socket, sys
for p in [int(x) for x in sys.argv[1:]]:
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", p))
        s.close()
        print(p)
        sys.exit(0)
    except OSError:
        s.close()
s = socket.socket()
s.bind(("127.0.0.1", 0))
p = s.getsockname()[1]
s.close()
print(p)
' "$@"
}

API_ADDR="${ARTEX_ADDR:-127.0.0.1:$(pick_free_port 8787 18787 28787)}"
PROXY_ADDR="${ARTEX_PROXY:-127.0.0.1:$(pick_free_port 8788 18788 28788)}"
LLM_PORT="${ARTEX_MOCK_PORT:-$(pick_free_port 18080 18081 28080)}"

MOCK_PID=""
ARTEX_PID=""

cleanup() {
    echo ""
    echo "[orchestrate] Shutting down background processes..."
    if [[ -n "$ARTEX_PID" ]] && kill -0 "$ARTEX_PID" 2>/dev/null; then
        kill "$ARTEX_PID" 2>/dev/null || true
        wait "$ARTEX_PID" 2>/dev/null || true
    fi
    if [[ -n "$MOCK_PID" ]] && kill -0 "$MOCK_PID" 2>/dev/null; then
        kill "$MOCK_PID" 2>/dev/null || true
        wait "$MOCK_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

if [[ ! -x "$ROOT_DIR/artex" ]]; then
    echo "[orchestrate] Building ./artex..."
    make
fi

if [[ "${ARTEX_KEEP_DATA:-0}" != "1" ]]; then
    rm -rf "$DATA_DIR"
fi
mkdir -p "$DATA_DIR"

if [[ -n "${GROQ_API_KEY:-}" ]]; then
    LLM_PROVIDER="openai"
    LLM_MODEL="${ARTEX_LLM_MODEL:-llama-3.3-70b-versatile}"
    LLM_KEY="$GROQ_API_KEY"
    LLM_BASE="http://127.0.0.1:${LLM_PORT}/openai/v1"
    echo "[orchestrate] Starting mockAgent HTTPS gateway -> https://api.groq.com on :${LLM_PORT}..."
    python3 "$ROOT_DIR/mockAgent/mock_agent.py" --host 127.0.0.1 --port "$LLM_PORT" --upstream "https://api.groq.com" \
        >"$DATA_DIR/mockagent.log" 2>&1 &
    MOCK_PID=$!
else
    LLM_PROVIDER="openai"
    LLM_MODEL="mock-toy-smart-1"
    LLM_KEY="mock-key"
    LLM_BASE="http://127.0.0.1:${LLM_PORT}/v1"
    echo "[orchestrate] Starting toy-smart mockAgent server on :${LLM_PORT}..."
    python3 "$ROOT_DIR/mockAgent/mock_agent.py" --host 127.0.0.1 --port "$LLM_PORT" \
        >"$DATA_DIR/mockagent.log" 2>&1 &
    MOCK_PID=$!
fi

ready=0
for _ in $(seq 1 30); do
    if curl -sf "http://127.0.0.1:${LLM_PORT}/health" >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 0.1
done
if [[ "$ready" -ne 1 ]]; then
    echo "[orchestrate] error: mockAgent failed to start (see $DATA_DIR/mockagent.log)"
    cat "$DATA_DIR/mockagent.log"
    exit 1
fi

echo "[orchestrate] Starting ./artex serve on http://${API_ADDR} (proxy ${PROXY_ADDR})..."
ARTEX_LLM_PROVIDER="$LLM_PROVIDER" \
ARTEX_LLM_BASE_URL="$LLM_BASE" \
ARTEX_LLM_MODEL="$LLM_MODEL" \
ARTEX_LLM_API_KEY="$LLM_KEY" \
ARTEX_ADMIN_PASSWORD="$ADMIN_PASS" \
"$ROOT_DIR/artex" serve -addr "$API_ADDR" -data "$DATA_DIR" -proxy "$PROXY_ADDR" \
    >"$DATA_DIR/artex.log" 2>&1 &
ARTEX_PID=$!

srv_ready=0
for _ in $(seq 1 40); do
    if ! kill -0 "$ARTEX_PID" 2>/dev/null; then
        echo "[orchestrate] error: artex server exited early:"
        cat "$DATA_DIR/artex.log"
        exit 1
    fi
    if curl -sf "http://${API_ADDR}/api/health" >/dev/null 2>&1; then
        srv_ready=1
        break
    fi
    sleep 0.1
done
if [[ "$srv_ready" -ne 1 ]]; then
    echo "[orchestrate] error: artex server did not respond on ${API_ADDR}"
    cat "$DATA_DIR/artex.log"
    exit 1
fi

TOKEN=$(curl -sf -X POST "http://${API_ADDR}/api/auth/login" \
    -H 'Content-Type: application/json' \
    -d "{\"password\":\"${ADMIN_PASS}\"}" | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')

echo "[orchestrate] Creating task with prompt: \"$GOAL\""
TASK_JSON=$(curl -sf -X POST "http://${API_ADDR}/api/tasks" \
    -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' \
    -d "$(python3 -c 'import json,sys; print(json.dumps({"name": sys.argv[1], "goal": sys.argv[2]}))' "$TASK_NAME" "$GOAL")")
TASK_ID=$(python3 -c 'import sys,json; print(json.loads(sys.argv[1])["id"])' "$TASK_JSON")
echo "[orchestrate] Created task #$TASK_ID — waiting for autonomous exploration graph..."

for _ in $(seq 1 25); do
    STATUS=$(curl -sf -H "Authorization: Bearer $TOKEN" "http://${API_ADDR}/api/tasks" \
        | python3 -c 'import sys,json; ts=json.load(sys.stdin); print(next((t["status"] for t in ts if t["id"]==int(sys.argv[1])), ""))' "$TASK_ID")
    if [[ "$STATUS" == "done" ]]; then
        break
    fi
    sleep 0.4
done

echo "[orchestrate] Exploration summary (status=$STATUS):"
curl -sf -H "Authorization: Bearer $TOKEN" "http://${API_ADDR}/api/tasks/${TASK_ID}/graph" \
    | python3 -c 'import sys,json; g=json.load(sys.stdin); print("  nodes=%d, edges=%d, anchors=%d" % (len(g["nodes"]), len(g["edges"]), len(g["anchors"])))'

echo ""
echo "[orchestrate] Launching Raven 2D Dual-Graph Explorer GUI..."
echo "  Controls: click node = highlight lineage | h/j/k/l = parent/sibling/child | f <id> + Enter = jump | right-click = menu"
"$ROOT_DIR/artex" gui --data "$DATA_DIR" --task "$TASK_ID" -proxy ""
