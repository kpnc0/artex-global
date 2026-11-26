# ARTEX — C11 Single-Binary Edition

**An autonomous penetration-testing system driven by LLM multi-agents**, rewritten in ISO C11 + POSIX with an embedded **Raven** 2D Dual-Graph Explorer GUI (`<Raven.h>`).

> **Authorized Use Only:** ARTEX may be used only against targets you own or for which you have explicit written authorization. See [LICENSE](LICENSE), [SECURITY.md](SECURITY.md), and [docs/defense-en.md](docs/defense-en.md).

---

## Architecture

ARTEX compiles into a **single functional binary (`./artex`)** with zero additional runtime dependencies beyond standard C11/POSIX libc and the system Raven GUI library (`libraven.a`).

```
artex-global/
├── Makefile
├── include/
│   ├── artex.h           # Config, i18n (en/ko/zh/es/ja), UTF-8/time/path utilities
│   ├── artex_json.h      # Zero-dependency JSON AST parser, serializer & string buffer
│   ├── artex_crypto.h    # SHA-256, HMAC-SHA256, PBKDF2-SHA256, Base64URL, HS256 JWT
│   ├── artex_db.h        # Dual-graph JSONL store (assets, companies, tasks, exploration DAG)
│   ├── artex_guard.h     # PreToolUse intercept rules, audit log & Observer classification
│   ├── artex_llm.h       # POSIX HTTP client, OpenAI/Anthropic adapters & llmpool failover
│   ├── artex_traffic.h   # Recording HTTP/CONNECT proxy & traffic search index
│   ├── artex_agent.h     # ToolSet, planner/worker engine, SSE broadcaster, reporter & notify
│   ├── artex_server.h    # Multi-threaded HTTP/1.1 REST API & SSE server
│   └── artex_gui.h       # Raven 2D Flow DAG Explorer ported from stingtrail_gui
├── src/
│   ├── json.c crypto.c config.c db.c guard.c llm.c traffic.c
│   ├── agent.c engine.c report.c server.c gui.c main.c
├── mockAgent/
│   └── mock_agent.py     # Toy-smart mock LLM API server & HTTP->HTTPS gateway (--upstream)
└── tests/
    └── test_artex.c      # Unit + integration + headless Raven GUI test suite
```

### Core Subsystems

- **Dual-Graph Store (`src/db.c`)**: Thread-safe (`pthread_rwlock_t`) in-memory store backed by an `fsync`'d append-only JSONL journal (`data/artex.jsonl`). Tracks both the **Asset Graph** (`root_domain`, `subdomain`, `ip`, `service`, `app`, `endpoint`, C-segments, company-scope attribution, DSL search) and the **Exploration Graph** (`begin`, `goal`, `intent`, `fact`, `finding`, `hint`, `digest`, directed edges, and asset anchors).
- **Raven 2D Dual-Graph GUI (`src/gui.c`)**: Ported from `stingtrail_gui` to ARTEX's dual-graph model, featuring:
  - Semantic glow coding (`#016064` roots/assets, `#29AB87` met/done/confirmed, `#FF9500` active/open, `#FF3B30` blocked/dismissed, `#FC46AA` facts/hints).
  - Vim navigation (`h` parent, `j` next sibling, `k` previous sibling, `l` first child, `f <id> + Enter` ID jump) with smoothstep camera transitions.
  - Read-only context menu (`Go to Parent`, `Go to First Child`, `Go to Random Child`, `Vertical View`, `Center / Frame All`, `See only this`, `See all`).
  - Spatial render-distance culling (`1800` canvas units default, 15% hysteresis, preserving 1-hop parent/children of focused nodes) and automatic headless fallback (`R_BACKEND_NULL`) when no display is present.
- **HTTP/1.1 API, SSE & Auth (`src/server.c`, `src/crypto.c`)**: PBKDF2-SHA256 admin credentials, HS256 JWT tokens bound to the password hash, first-run setup token (`ARTEX_SETUP_TOKEN`), `/api/tasks`, `/api/tasks/{id}/graph`, `/api/tasks/{id}/events` (SSE), `/api/tasks/{id}/chat`, `/api/tasks/{id}/report`, `/api/assets`, and `/api/llm/profiles`.
- **Guard, Engine & Recording Proxy (`src/guard.c`, `src/engine.c`, `src/traffic.c`)**: PreToolUse destructive-command and policy rules, PostToolUse WAF/403/429 attribution, event-driven planner/worker loops, and an HTTP/`CONNECT` recording proxy.

---

## Build & Test

```bash
make clean
make
make test
```

This produces a single binary `./artex` at the repository root and runs `build/test_artex`.

---

## Usage

```bash
# One-command orchestrated demo (starts mockAgent or Groq gateway, ./artex serve, runs a premade prompt, and launches the Raven GUI)
./orchestrate.sh
# Or with Groq or a custom prompt:
GROQ_API_KEY=gsk_... ./orchestrate.sh "Check auth endpoints on http://acme.local:8080"

# Run headless HTTP server (:8787), recording proxy (:8788), and engine
./artex serve -addr 127.0.0.1:8787 -data data -proxy 127.0.0.1:8788

# Launch Raven 2D Dual-Graph Explorer (falls back to headless summary if DISPLAY is unset)
./artex gui --data data [--task <id>] [--render-distance 1800]

# Direct CLI operations
./artex task create "Audit example.local"
./artex task list
./artex task report 1
./artex graph node 1 intent "Probe /admin"
./artex graph export 1
./artex asset add service http://127.0.0.1:8787
./artex asset search "8787"
./artex guard check Bash '{"command":"rm -rf /"}'
```
