#!/usr/bin/env bash
set -euo pipefail
echo "=== Running AI Privacy Proxy tests ==="
(cd final-project && python3 -m unittest discover -s tests -v)
echo "=== Running all 5 InfoSec labs ==="
python3 labs/lab1_crypto_3des_rsa_signature/lab1.py
python3 labs/lab2_kerberos_auth/lab2.py
python3 labs/lab3_arp_spoofing/lab3.py
python3 labs/lab4_tcp_syn_flood/lab4.py
python3 labs/lab5_udp_port_scanner/lab5.py
echo "ALL CHECKS PASSED."
