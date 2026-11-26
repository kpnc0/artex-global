#!/usr/bin/env python3
"""
mockAgent: Zero-dependency "toy smart" OpenAI + Anthropic compatible LLM server
for testing ARTEX's planner, worker, and mainagent loops end-to-end.
"""

import argparse
import json
import re
import ssl
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UPSTREAM_BASE = ""


def extract_target(text: str) -> str:
    url_m = re.search(r"https?://[^\s\"'<>]+", text)
    if url_m:
        return url_m.group(0)
    host_m = re.search(r"\b([a-zA-Z0-9.-]+\.(?:local|internal|com|net|org|io)|(?:\d{1,3}\.){3}\d{1,3})(?::\d+)?\b", text)
    if host_m:
        return host_m.group(0)
    return "target.local"


def parse_graph_from_text(text: str) -> dict:
    idx = text.find("Graph:")
    if idx == -1:
        return {"nodes": [], "edges": [], "anchors": []}
    raw = text[idx + 6 :].strip()
    try:
        return json.loads(raw)
    except Exception:
        return {"nodes": [], "edges": [], "anchors": []}


def handle_planner(user_text: str) -> str:
    goal_m = re.search(r"Goal:\s*(.+)", user_text)
    goal = goal_m.group(1).strip() if goal_m else "Security audit"
    target = extract_target(goal)
    graph = parse_graph_from_text(user_text)
    nodes = graph.get("nodes", [])

    goals = [n for n in nodes if n.get("kind") == "goal"]
    intents = [n for n in nodes if n.get("kind") == "intent"]
    facts = [n for n in nodes if n.get("kind") == "fact"]
    findings = [n for n in nodes if n.get("kind") == "finding"]
    hints = [n for n in nodes if n.get("kind") == "hint"]

    open_or_running = [i for i in intents if i.get("state") in ("open", "running")]
    if open_or_running:
        return json.dumps({
            "reply": f"Planner waiting: {len(open_or_running)} active intent(s) in flight for {target}."
        })

    # Address any human hint not yet turned into an intent
    for h in hints:
        h_sum = h.get("summary", "")
        if h_sum and not any(h_sum.lower() in i.get("summary", "").lower() for i in intents):
            return json.dumps({
                "action": "add_intent",
                "args": {
                    "summary": f"Investigate human hint: {h_sum}",
                    "detail": f"Triggered by hint #{h.get('id')}",
                    "priority": 10,
                    "parent_id": h.get("id", 0),
                },
                "reply": f"Planner spawned priority-10 intent for hint: {h_sum}",
            })

    done_intents = [i for i in intents if i.get("state") == "done"]

    # Step 1: initial recon
    if len(intents) == 0:
        parent_id = goals[0]["id"] if goals else 0
        return json.dumps({
            "action": "add_intent",
            "args": {
                "summary": f"Enumerate HTTP endpoints and service headers on {target}",
                "detail": f"Initial reconnaissance derived from goal: {goal}",
                "priority": 9,
                "parent_id": parent_id,
            },
            "reply": f"Planner dispatched initial reconnaissance intent on {target}.",
        })

    # Step 2: deeper vulnerability check based on goal keywords
    if len(done_intents) == 1 and len(intents) == 1:
        g_low = goal.lower()
        if "idor" in g_low:
            probe = f"Test object-level authorization (IDOR) on {target}/api/users/1"
        elif "sqli" in g_low or "sql" in g_low:
            probe = f"Test SQL injection parameters on {target}/login"
        elif "xss" in g_low:
            probe = f"Test reflected XSS payloads on {target}/search"
        else:
            probe = f"Probe administrative endpoints and authentication controls on {target}/admin"

        parent_id = facts[-1]["id"] if facts else (goals[0]["id"] if goals else 0)
        return json.dumps({
            "action": "add_intent",
            "args": {
                "summary": probe,
                "detail": "Follow-up deep verification step",
                "priority": 8,
                "parent_id": parent_id,
            },
            "reply": f"Planner dispatched follow-up intent: {probe}",
        })

    # Step 3: prove open goals once >= 2 intents completed or finding recorded
    open_goals = [g for g in goals if g.get("state") == "open"]
    if open_goals and (len(done_intents) >= 2 or len(findings) >= 1):
        proof_id = findings[-1]["id"] if findings else (facts[-1]["id"] if facts else done_intents[-1]["id"])
        return json.dumps({
            "action": "prove_goal",
            "args": {
                "goal_id": open_goals[0]["id"],
                "proof_id": proof_id,
            },
            "reply": f"Planner proved goal #{open_goals[0]['id']} using evidence node #{proof_id}.",
        })

    return json.dumps({"reply": "Planner idle: no additional uncovered directions."})


def handle_worker(intent_text: str) -> str:
    target = extract_target(intent_text)
    low = intent_text.lower()
    host = re.sub(r"^https?://", "", target).split("/")[0].split(":")[0]
    port = 8080 if ":8080" in target else (443 if target.startswith("https://") else 80)
    url = target if target.startswith("http") else f"http://{target}"

    actions = [
        {
            "action": "insert_assets",
            "args": {
                "type": "service",
                "domain": host,
                "root_domain": ".".join(host.split(".")[-2:]) if "." in host else host,
                "port": port,
                "url": url,
                "service_type": "http",
                "status_code": 200,
                "page_title": f"{host} Portal",
                "technologies": "nginx,artex-demo",
            },
        }
    ]

    if any(k in low for k in ("idor", "admin", "auth", "sqli", "xss", "probe", "hint", "test")):
        if "idor" in low:
            vc, sev, summary = "idor", "high", f"Broken Object Level Authorization (IDOR) on {url}"
            poc = f"GET {url}/api/users/1 HTTP/1.1 -> 200 OK (unauthenticated user record returned)"
        elif "sqli" in low or "sql" in low:
            vc, sev, summary = "sqli", "critical", f"SQL Injection in login parameter on {url}"
            poc = f"POST {url}/login user=admin'-- -> 200 OK (auth bypass)"
        elif "xss" in low:
            vc, sev, summary = "xss", "medium", f"Reflected XSS in query parameter on {url}"
            poc = f"GET {url}/search?q=<svg/onload=alert(1)> -> reflected unescaped"
        else:
            vc, sev, summary = "auth-misconfig", "high", f"Unprotected administrative endpoint exposed on {url}"
            poc = f"GET {url}/admin HTTP/1.1 -> 200 OK (missing session enforcement)"

        actions.append({
            "action": "record_fact",
            "args": {
                "summary": f"Observed exploitable response while executing: {intent_text}",
                "detail": poc,
            },
        })
        actions.append({
            "action": "report_finding",
            "args": {
                "summary": summary,
                "detail": f"Verified automatically by mockAgent worker during intent: {intent_text}",
                "vulnclass": vc,
                "severity": sev,
                "poc": poc,
            },
        })
        reply = f"Worker completed '{intent_text}' -> confirmed finding: {summary}"
    else:
        actions.append({
            "action": "record_fact",
            "args": {
                "summary": f"Discovered HTTP service on {url} (200 OK, nginx) with /admin and /api/users/1",
                "detail": f"Reconnaissance completed for {intent_text}",
            },
        })
        reply = f"Worker completed recon on {url}: discovered /admin and /api/users/1."

    return json.dumps({"actions": actions, "reply": reply})


def handle_mainagent(user_text: str) -> str:
    msg_m = re.search(r"Message:\s*(.+?)\nGraph:", user_text, re.DOTALL)
    msg = msg_m.group(1).strip() if msg_m else user_text.strip()
    low = msg.lower()
    graph = parse_graph_from_text(user_text)
    nodes = graph.get("nodes", [])

    goals = [n for n in nodes if n.get("kind") == "goal"]
    intents = [n for n in nodes if n.get("kind") == "intent"]
    facts = [n for n in nodes if n.get("kind") == "fact"]
    findings = [n for n in nodes if n.get("kind") == "finding"]

    if low in ("help", "?"):
        return json.dumps({
            "reply": "mockAgent commands: 'status', 'findings', 'probe <target>', 'hint <text>', 'prove'."
        })

    if any(w in low for w in ("finding", "vuln", "report")):
        if not findings:
            return json.dumps({"reply": "No confirmed findings recorded yet."})
        lines = [f"- [{f.get('severity','info').upper()}] {f.get('summary')}" for f in findings]
        return json.dumps({"reply": "Confirmed findings:\n" + "\n".join(lines)})

    if any(low.startswith(p) for p in ("probe ", "test ", "check ", "scan ", "intent ")):
        target = msg.split(" ", 1)[1].strip()
        return json.dumps({
            "action": "add_intent",
            "args": {"summary": f"Probe {target}", "priority": 9},
            "reply": f"Injected high-priority intent: Probe {target}",
        })

    if any(low.startswith(p) for p in ("hint ", "focus ")):
        text = msg.split(" ", 1)[1].strip()
        return json.dumps({
            "action": "add_hint",
            "args": {"text": text},
            "reply": f"Recorded strategic hint for planner: {text}",
        })

    if "prove" in low or "complete" in low or "finish" in low:
        open_goals = [g for g in goals if g.get("state") == "open"]
        if open_goals:
            proof_id = findings[-1]["id"] if findings else (facts[-1]["id"] if facts else 0)
            return json.dumps({
                "action": "prove_goal",
                "args": {"goal_id": open_goals[0]["id"], "proof_id": proof_id},
                "reply": f"Marked goal #{open_goals[0]['id']} as met.",
            })

    return json.dumps({
        "reply": (
            f"mockAgent status: {len(goals)} goal(s), {len(intents)} intent(s), "
            f"{len(facts)} fact(s), {len(findings)} finding(s). "
            "Try 'probe <target>', 'hint <text>', 'findings', or 'help'."
        )
    })


def handle_generic(user_text: str) -> str:
    txt = user_text.strip()
    low = txt.lower()
    if low in ("ping", "hello", "hi", "hey"):
        return "pong! mockAgent is online and ready for ARTEX commands."
    if low == "help":
        return "mockAgent toy-smart API supports OpenAI (/v1/chat/completions) & Anthropic (/v1/messages), math, echo, and ARTEX planner/worker/mainagent loops."
    if low.startswith("echo "):
        return txt[5:]
    math_m = re.fullmatch(r"\s*(\d+)\s*([+\-*/])\s*(\d+)\s*", txt)
    if math_m:
        a, op, b = int(math_m.group(1)), math_m.group(2), int(math_m.group(3))
        if op == "+": val = a + b
        elif op == "-": val = a - b
        elif op == "*": val = a * b
        else: val = a / b if b != 0 else "div0"
        return f"{a} {op} {b} = {val}"
    return f"mockAgent processed: {txt}"


def generate_reply(system_text: str, messages: list) -> str:
    user_text = ""
    for m in reversed(messages):
        if m.get("role") == "user":
            c = m.get("content", "")
            user_text = c if isinstance(c, str) else json.dumps(c)
            break

    sys_low = system_text.lower()
    if "artex autonomous planner" in sys_low:
        return handle_planner(user_text)
    if "artex execution worker" in sys_low:
        return handle_worker(user_text)
    if "human-in-the-loop main agent" in sys_low:
        return handle_mainagent(user_text)
    return handle_generic(user_text)


class MockAgentHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print(f"[mockAgent] {self.address_string()} - {fmt % args}")

    def _send_json(self, code: int, obj: dict):
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _forward_upstream(self, method: str, body: bytes = None):
        target_url = UPSTREAM_BASE.rstrip("/") + self.path
        fwd_headers = {}
        for h in ("Authorization", "x-api-key", "anthropic-version", "Content-Type", "Accept"):
            val = self.headers.get(h)
            if val:
                fwd_headers[h] = val
        fwd_headers["User-Agent"] = "artex-gateway/1.0"

        req = urllib.request.Request(target_url, data=body, headers=fwd_headers, method=method)
        ctx = ssl.create_default_context()
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=60) as resp:
                resp_body = resp.read()
                ctype = resp.headers.get("Content-Type", "application/json")
                self.send_response(resp.status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(resp_body)))
                self.end_headers()
                self.wfile.write(resp_body)
        except urllib.error.HTTPError as e:
            err_body = e.read()
            ctype = e.headers.get("Content-Type", "application/json") if e.headers else "application/json"
            self.send_response(e.code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(err_body)))
            self.end_headers()
            self.wfile.write(err_body)
        except Exception as e:
            self._send_json(502, {"error": f"upstream gateway error: {e}"})

    def do_GET(self):
        if self.path == "/health":
            self._send_json(200, {
                "ok": True,
                "service": "mockAgent",
                "mode": "gateway" if UPSTREAM_BASE else "toy-smart",
                "upstream": UPSTREAM_BASE or None,
            })
            return
        if UPSTREAM_BASE:
            self._forward_upstream("GET")
            return
        if self.path in ("/v1/models", "/models"):
            self._send_json(200, {
                "object": "list",
                "data": [{"id": "mock-toy-smart-1", "object": "model", "owned_by": "mockAgent"}],
            })
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else b"{}"
        if UPSTREAM_BASE:
            self._forward_upstream("POST", body)
            return
        try:
            req = json.loads(body.decode("utf-8"))
        except Exception:
            self._send_json(400, {"error": "invalid json"})
            return

        messages = req.get("messages", [])
        model = req.get("model", "mock-toy-smart-1")

        if self.path == "/v1/messages":
            system_text = req.get("system", "")
            reply = generate_reply(system_text, messages)
            self._send_json(200, {
                "id": f"msg_{int(time.time() * 1000)}",
                "type": "message",
                "role": "assistant",
                "model": model,
                "content": [{"type": "text", "text": reply}],
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 42, "output_tokens": 24},
            })
            return

        if self.path in ("/v1/chat/completions", "/chat/completions"):
            sys_parts = [m.get("content", "") for m in messages if m.get("role") == "system"]
            system_text = "\n".join(p for p in sys_parts if isinstance(p, str))
            reply = generate_reply(system_text, messages)
            self._send_json(200, {
                "id": f"chatcmpl-{int(time.time() * 1000)}",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": model,
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": reply},
                    "finish_reason": "stop",
                }],
                "usage": {"prompt_tokens": 42, "completion_tokens": 24, "total_tokens": 66},
            })
            return

        self._send_json(404, {"error": f"unsupported endpoint: {self.path}"})


def main():
    global UPSTREAM_BASE
    ap = argparse.ArgumentParser(description="ARTEX toy-smart mock LLM API server & HTTP->HTTPS gateway")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--upstream", default="", help="Optional HTTPS base URL to relay to (e.g. https://api.groq.com)")
    args = ap.parse_args()
    UPSTREAM_BASE = args.upstream.strip()
    srv = ThreadingHTTPServer((args.host, args.port), MockAgentHandler)
    if UPSTREAM_BASE:
        print(f"[mockAgent] HTTP->HTTPS gateway listening on http://{args.host}:{args.port} -> {UPSTREAM_BASE}")
    else:
        print(f"[mockAgent] listening on http://{args.host}:{args.port} (OpenAI /v1/chat/completions + Anthropic /v1/messages)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[mockAgent] shutting down")
        srv.server_close()


if __name__ == "__main__":
    main()
