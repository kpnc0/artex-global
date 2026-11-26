# mockAgent — Toy-Smart LLM API Server for Testing ARTEX

`mockAgent` is a zero-dependency, OpenAI- and Anthropic-compatible mock LLM API server designed to drive ARTEX's full autonomous loop (**Planner → Worker → Asset/Exploration Dual Graph → Findings → Goal Met → Report**) and **MainAgent** chat without external API keys.

## Endpoints

- `GET /health`
- `GET /v1/models`
- `POST /v1/chat/completions` (and `POST /chat/completions`) — OpenAI Chat Completions format
- `POST /v1/messages` — Anthropic Messages format

## Quick Start

1. **Start `mockAgent`** (terminal 1):
   ```bash
   python3 mockAgent/mock_agent.py --host 127.0.0.1 --port 8080
   ```

2. **Start `artex` pointed at `mockAgent`** (terminal 2):
   ```bash
   ARTEX_LLM_PROVIDER=openai \
   ARTEX_LLM_BASE_URL=http://127.0.0.1:8080/v1 \
   ARTEX_LLM_MODEL=mock-toy-smart-1 \
   ARTEX_LLM_API_KEY=mock-key \
   ARTEX_ADMIN_PASSWORD=TestPassword123 \
   ./artex serve -addr 127.0.0.1:8787 -data data -proxy 127.0.0.1:8788
   ```

3. **Create a task and watch it autonomously explore and complete**:
   ```bash
   TOKEN=$(curl -s -X POST http://127.0.0.1:8787/api/auth/login \
     -H 'Content-Type: application/json' \
     -d '{"password":"TestPassword123"}' | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')

   curl -s -X POST http://127.0.0.1:8787/api/tasks \
     -H "Authorization: Bearer $TOKEN" \
     -H 'Content-Type: application/json' \
     -d '{"name":"Juice Shop Demo","goal":"Find IDOR on http://acme.local:8080"}'
   ```

   Within a few seconds:
   - The **Planner** spawns an HTTP recon intent, then an IDOR test intent.
   - The **Worker** registers the `service` asset, records a `fact`, and reports a `high` severity IDOR `finding`.
   - The **Planner** calls `prove_goal`, marking the goal `met` and completing the task (`status: "done"`).

4. **Chat with MainAgent or view in Raven GUI**:
   ```bash
   curl -s -X POST http://127.0.0.1:8787/api/tasks/1/chat \
     -H "Authorization: Bearer $TOKEN" \
     -H 'Content-Type: application/json' \
     -d '{"message":"findings"}'

   ./artex gui --data data
   ```

## HTTP → HTTPS Gateway Mode (for Groq, OpenAI, Anthropic)

Because `./artex` has zero external TLS dependencies, `mockAgent` also doubles as a local HTTP → HTTPS gateway via `--upstream`:

1. **Start the gateway targeting Groq**:
   ```bash
   python3 mockAgent/mock_agent.py --host 127.0.0.1 --port 8081 --upstream https://api.groq.com
   ```

2. **Point ARTEX at the gateway with your Groq API key**:
   ```bash
   ARTEX_LLM_PROVIDER=openai \
   ARTEX_LLM_BASE_URL=http://127.0.0.1:8081/openai/v1 \
   ARTEX_LLM_MODEL=llama-3.3-70b-versatile \
   ARTEX_LLM_API_KEY=gsk_your_groq_key_here \
   ./artex serve -addr 127.0.0.1:8787 -data data -proxy 127.0.0.1:8788
   ```

## Toy-Smart Direct Test Commands

You can also test `mockAgent` directly with `curl`:
- `"ping"` / `"hello"` → `"pong! mockAgent is online..."`
- `"2 + 2"` → `"2 + 2 = 4"`
- `"echo test"` → `"test"`
- In ARTEX MainAgent chat: `"status"`, `"findings"`, `"probe /secret"`, `"hint check cookies"`, `"prove"`, `"help"`.
