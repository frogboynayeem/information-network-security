# AI Privacy Proxy for LLM Workloads

**Course:** Information & Network Security — China University of Petroleum, Beijing (CUPB)  
**Author:** Moshfiqur Rahman Nayeem (逸沐), Student ID `2023030060`  
**Instructor:** Prof. Bruce

## Overview
A zero-dependency Python reverse proxy designed to run within `worker-vps`'s `120M` RAM cgroup slice. It intercepts OpenAI-compatible `/v1/chat/completions` requests before they leave the trusted network boundary, replaces sensitive PII and secrets with deterministic, session-scoped synthetic tokens (e.g., `[EMAIL_1]`, `[API_KEY_1]`), restores the original entities in the LLM's response, and logs zero-plaintext-PII audit trails (keyed HMAC-SHA256 entity digests + latency metrics) to PocketBase (with automatic SQLite fallback).

## Quickstart

```bash
# 1. Run automated unit & end-to-end integration tests
python3 -m unittest discover -s tests -v

# 2. Run the 60-prompt accuracy, latency, and memory benchmark suite
python3 benchmarks/run_benchmarks.py

# 3. Start the proxy locally in offline demo mode
python3 -m proxy.server --host 127.0.0.1 --port 8080 --mock-upstream

# 4. Start against a live upstream LLM + PocketBase instance
UPSTREAM_API_KEY="sk-..." python3 -m proxy.server \
  --host 127.0.0.1 --port 8080 \
  --upstream-url "https://api.openai.com/v1/chat/completions" \
  --pocketbase-url "http://127.0.0.1:8090"
```

## Push to GitHub
This archive is pre-initialized as a local Git repository. To publish it on GitHub:

```bash
unzip ai-privacy-proxy-repo.zip -d ai-privacy-proxy
cd ai-privacy-proxy
git remote add origin git@github.com:frogboynayeem/ai-privacy-proxy.git
git push -u origin main
```
