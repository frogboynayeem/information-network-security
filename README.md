# Information & Network Security — Labs & AI Privacy Proxy

Coursework implementations and final project for **Information & Network Security** at **China University of Petroleum, Beijing (CUPB)** (Fall 2026, Instructor: Prof. Bruce).

**Author:** Moshfiqur Rahman Nayeem (逸沐) — Student ID `2023030060`  
**Selected Track:** Track 2 — Data Masking (Option 2: Runnable Demo Development)

## Repository Structure

| Module | Topic | Key Primitives / Highlights | Run Command |
| :--- | :--- | :--- | :--- |
| [`labs/lab1_crypto_3des_rsa_signature`](labs/lab1_crypto_3des_rsa_signature) | 3DES, RSA & Digital Signatures | S-DES two-key EDE, Extended Euclidean Algorithm, fast modular exponentiation, tampering verification | `python3 labs/lab1_crypto_3des_rsa_signature/lab1.py` |
| [`labs/lab2_kerberos_auth`](labs/lab2_kerberos_auth) | Kerberos Authentication | AS/TGS ticket exchange, TGT & service tickets, session key derivation | `python3 labs/lab2_kerberos_auth/lab2.py` |
| [`labs/lab3_arp_spoofing`](labs/lab3_arp_spoofing) | ARP Protocol & Spoofing | RFC 826 stateless cache update, ARP poisoning, gratuitous ARP, repeated overwrites | `python3 labs/lab3_arp_spoofing/lab3.py` |
| [`labs/lab4_tcp_syn_flood`](labs/lab4_tcp_syn_flood) | TCP State Machine & SYN Flood | Three-way handshake, bounded half-open/full queues, SYN flood saturation & FIN release | `python3 labs/lab4_tcp_syn_flood/lab4.py` |
| [`labs/lab5_udp_port_scanner`](labs/lab5_udp_port_scanner) | UDP Port Scanner | Simulated open/closed/filtered states, ICMP Port Unreachable, timeout sensitivity | `python3 labs/lab5_udp_port_scanner/lab5.py` |
| [`final-project`](final-project) | **AI Privacy Proxy for LLM Workloads** | Zero-dependency OpenAI-compatible reverse proxy, bearer auth, principal-scoped session vault, Luhn & ISO 7064 checksum PII detection, fail-closed schema checks, PocketBase HMAC-SHA256 audit logging, full editorial technical report | `cd final-project && python3 -m unittest discover -s tests -v` |

## Final Project Highlights (`final-project/`)

- **Hardened Prompt-Time Privacy Proxy:** Intercepts OpenAI-compatible `/v1/chat/completions` traffic inside a `120 MB` Linux memory cgroup, enforces constant-time bearer authentication, `(principal_id, session_id)` vault isolation, admin-token authorization on `/audit/recent`, a `256 KB` payload cap, and fail-closed validation of structured text and `tool_calls` payloads.
- **Checksum-Validated Detection & Collision-Safe Restoration:** Detects 10 entity classes (`EMAIL`, `PHONE`, `CN_ID`, `SSN`, `CREDIT_CARD`, `IPV4`, `API_KEY`, `STUDENT_ID`, `PERSON`, `CUSTOM_SECRET`) with Luhn and ISO 7064 MOD 11-2 validation, substitutes session-scoped placeholders (`[EMAIL_1]`), restores responses via single-pass longest-token-first matching, and logs zero-plaintext-PII HMAC-SHA256 digests to PocketBase (with automatic SQLite fallback).
- **Verified Benchmarks (`final-project/benchmarks/results.json`):**
  - **Security & Concurrency Tests:** `9/9` passing (`tests/test_proxy.py`).
  - **70-Prompt Structured Corpus & Checksum Ablation:** `1.0000` precision and recall across `63` ground-truth entities (95% Clopper-Pearson CI `[0.9431, 1.0000]`); mathematical validation cuts hard-negative FPR across `20` technical prompts from `30.0%` (`6/20`, 8 FP spans) to `0.0%` (`0/20`, 95% CI `[0.0000, 0.1684]`).
  - **Core CPU vs. Live HTTP E2E Overhead:** Isolated core tokenize+restore `p50 = 0.119 ms` (29 words), `0.388 ms` (224 words), `1.294 ms` (913 words) across `n = 500` runs; live 8-worker concurrent HTTP E2E sustains `188.8 req/s` (`p50 = 41.851 ms`, `p95 = 47.068 ms`, `p99 = 48.056 ms` across 200 requests and 40 active sessions).
  - **Live Daemon Memory Footprint:** Peak `VmHWM = 32.36 MB` (`27.0%` of the `120 MB` `worker-vps` systemd cgroup ceiling).
- **Technical Report:** Print-ready A4 duplex editorial report included at [`final-project/report/Final_Project_2023030060_Moshfiqur_Rahman_Nayeem.pdf`](final-project/report/Final_Project_2023030060_Moshfiqur_Rahman_Nayeem.pdf) and `.docx`.

## Quick Verification

```bash
# Run all 5 InfoSec labs + all 9 AI Privacy Proxy security/concurrency tests
bash scripts/verify_all.sh

# Run AI Privacy Proxy unit & live HTTP integration tests directly
cd final-project && python3 -m unittest discover -s tests -v

# Run 70-prompt corpus, checksum ablation, latency, and live HTTP concurrency benchmarks
python3 benchmarks/run_benchmarks.py
```
