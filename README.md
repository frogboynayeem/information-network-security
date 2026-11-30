# Information & Network Security — Labs & AI Privacy Proxy

Coursework implementations and final project for **Information & Network Security** at **China University of Petroleum, Beijing (CUPB)** (Fall 2026, Instructor: Prof. Bruce).

**Author:** Moshfiqur Rahman Nayeem (逸沐) — Student ID `2023030060`

## Repository Structure

| Module | Topic | Key Primitives / Highlights | Run Command |
| :--- | :--- | :--- | :--- |
| [`labs/lab1_crypto_3des_rsa_signature`](labs/lab1_crypto_3des_rsa_signature) | 3DES, RSA & Digital Signatures | S-DES two-key EDE, Extended Euclidean Algorithm, fast modular exponentiation, tampering verification | `python3 labs/lab1_crypto_3des_rsa_signature/lab1.py` |
| [`labs/lab2_kerberos_auth`](labs/lab2_kerberos_auth) | Kerberos Authentication | AS/TGS ticket exchange, TGT & service tickets, session key derivation | `python3 labs/lab2_kerberos_auth/lab2.py` |
| [`labs/lab3_arp_spoofing`](labs/lab3_arp_spoofing) | ARP Protocol & Spoofing | RFC 826 stateless cache update, ARP poisoning, gratuitous ARP, repeated overwrites | `python3 labs/lab3_arp_spoofing/lab3.py` |
| [`labs/lab4_tcp_syn_flood`](labs/lab4_tcp_syn_flood) | TCP State Machine & SYN Flood | Three-way handshake, bounded half-open/full queues, SYN flood saturation & FIN release | `python3 labs/lab4_tcp_syn_flood/lab4.py` |
| [`labs/lab5_udp_port_scanner`](labs/lab5_udp_port_scanner) | UDP Port Scanner | Simulated open/closed/filtered states, ICMP Port Unreachable, timeout sensitivity | `python3 labs/lab5_udp_port_scanner/lab5.py` |
| [`final-project`](final-project) | **AI Privacy Proxy for LLM Workloads** | Zero-dependency OpenAI-compatible reverse proxy, Luhn & ISO 7064 checksum PII detection, reversible session vault, PocketBase zero-PII HMAC audit logging, 12-page academic report | `cd final-project && python3 -m unittest discover -s tests -v` |

## Final Project Highlights (`final-project/`)

- **Zero-PII Egress & Auditability:** Intercepts `/v1/chat/completions`, swaps sensitive entities (`EMAIL`, `PHONE`, `CN_ID`, `SSN`, `CREDIT_CARD`, `IPV4`, `API_KEY`, `STUDENT_ID`, `PERSON`, `CUSTOM_SECRET`) with deterministic session-scoped tokens (`[EMAIL_1]`), restores originals via collision-safe longest-token-first matching, and logs keyed HMAC-SHA256 digests to PocketBase (with automatic SQLite fallback).
- **Verified Benchmarks:** 1.0000 precision and recall across 57 structured entities (95% Clopper-Pearson CI `[0.9373, 1.0000]`), 0.0000 hard-negative FPR across 15 technical prompts, `0.114 ± 0.012 ms` (29 words) to `1.358 ± 0.234 ms` (913 words) mean overhead across 500 runs, and `24.95 MB` RSS (`20.8%` of `worker-vps`'s `120 MB` cgroup cap).
- **Technical Report:** Print-ready A4 PDF included at [`final-project/report/Final_Project_2023030060_Moshfiqur_Rahman_Nayeem.pdf`](final-project/report/Final_Project_2023030060_Moshfiqur_Rahman_Nayeem.pdf).

## Quick Verification

```bash
# Run AI Privacy Proxy unit + end-to-end HTTP tests
cd final-project && python3 -m unittest discover -s tests -v

# Run 60-prompt accuracy, latency, and memory benchmarks
python3 benchmarks/run_benchmarks.py
```
