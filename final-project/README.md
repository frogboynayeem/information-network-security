# AI Privacy Proxy for Third-Party LLM Workloads

**Course:** Information & Network Security — China University of Petroleum, Beijing (CUPB)  
**Author:** Moshfiqur Rahman Nayeem (逸沐), Student ID `2023030060`  
**Instructor:** Prof. Bruce  
**Track:** Track 2 — Data Masking (Option 2: Runnable Demo Development)

## Overview
A hardened, zero-third-party-Python-dependency HTTP reverse proxy designed to run within `worker-vps`'s `120 MB` Linux systemd memory cgroup. It intercepts OpenAI-compatible `/v1/chat/completions` prompts before they cross the trusted network perimeter, enforces bearer-token authentication and `(principal_id, session_id)` vault isolation, strips detected PII and credentials using checksum-validated recognizers (Luhn + ISO 7064 MOD 11-2), restores original values in responses via single-pass longest-token-first matching, and records zero-plaintext-PII HMAC-SHA256 audit entries in PocketBase (with automatic SQLite fallback).

## Verified Measurements (`benchmarks/results.json`)
- **Automated Security & Concurrency Suite:** `9/9` passing (`tests/test_proxy.py`)
- **70-Prompt 10-Class Corpus (`63` entities + `20` hard negatives):** `1.0000` precision and recall (95% Clopper-Pearson CI `[0.9431, 1.0000]`), `0.0%` hard-negative FPR (95% CI `[0.0000, 0.1684]`) vs. `30.0%` (`6/20`) unvalidated regex ablation
- **Isolated Core CPU Latency (`n = 500`):** `0.119 ms` p50 (29 words), `0.388 ms` p50 (224 words), `1.294 ms` p50 (913 words)
- **Live 8-Worker Concurrent HTTP E2E (`n = 200`, 40 sessions):** `188.8 req/s`, `41.851 ms` p50, `47.068 ms` p95, `48.056 ms` p99 (including synchronous SQLite audit commits)
- **Standalone Daemon Peak Memory:** `32.36 MB` Peak `VmHWM` (`27.0%` of `120 MB` cgroup cap)

## Environment Configuration
- **Runtime:** Python 3.11+ standard library only (zero `pip` dependencies required)
- **Optional Audit Backend:** PocketBase (`pb_migrations/1732900000_create_privacy_audit_logs.js`); falls back automatically to local SQLite if PocketBase is unreachable
- **Environment Variables:** `PROXY_CLIENT_TOKENS` (client bearer tokens), `PROXY_AUDIT_TOKEN` (admin token for `/audit/recent`), `UPSTREAM_API_KEY` (LLM provider key), `AUDIT_HMAC_KEY_HEX` (64-hex-char audit HMAC key)

## Execution Steps

```bash
# 1. Run all 9 automated security, isolation, and concurrency tests
python3 -m unittest discover -s tests -v

# 2. Run the 70-prompt accuracy, checksum ablation, latency, and live HTTP benchmark suite
python3 benchmarks/run_benchmarks.py

# 3. Start the proxy locally in offline mock-upstream demo mode
python3 -m proxy.server --host 127.0.0.1 --port 8080 --mock-upstream

# 4. Start against a live upstream LLM + PocketBase instance
UPSTREAM_API_KEY="sk-..." python3 -m proxy.server \
  --host 127.0.0.1 --port 8080 \
  --upstream-url "https://api.openai.com/v1/chat/completions" \
  --pocketbase-url "http://127.0.0.1:8090"
```
