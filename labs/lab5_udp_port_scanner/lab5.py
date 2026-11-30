#!/usr/bin/env python3
"""
Lab 5: Implementation and Testing of a UDP Port Scanner
Course: Information and Network Security (CUPB)
Student: Moshfiqur Rahman Nayeem (2023030060)

This module implements a local simulated UDP port scanner without requiring
raw sockets or external network access. It models:
  1. A simulated target host (127.0.0.1) with preset open, closed, and
     filtered port rules.
  2. UDP probe packet construction and transmission with timeout control.
  3. Port state determination based on ICMP Port Unreachable responses,
     application-layer UDP replies, and timeout expiration.
  4. Single-port probing, batch range scanning, and timeout sensitivity tests.
"""

from dataclasses import dataclass
from enum import Enum
import argparse
import time
from typing import Dict, List, Optional, Tuple


class PortState(Enum):
    """Possible UDP port states determined by the scanner."""
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"


@dataclass
class UDPProbePacket:
    """Represents a simplified UDP probe packet sent to a target port."""
    src_ip: str
    dst_ip: str
    dst_port: int
    payload: bytes = b"UDP_PROBE"


@dataclass
class ProbeResponse:
    """Represents the simulated network response returned to the scanner."""
    response_type: str  # "UDP_RESPONSE" or "ICMP_PORT_UNREACHABLE"
    detail: str
    rtt_s: float


@dataclass
class ScanResult:
    """Stores the scan outcome for a single port."""
    port: int
    state: PortState
    response_type: str
    elapsed_ms: float


class SimulatedTargetHost:
    """
    Simulates a local target host (127.0.0.1) with preset port states.

    Response rules:
      - closed:   Immediately returns an ICMP Port Unreachable message.
      - filtered: Silently drops the UDP packet (simulating a firewall drop);
                  no response is returned before the scanner times out.
      - open:     Processes the UDP probe and returns a delayed service reply.
                  If the scanner's timeout is shorter than the service reply
                  latency, the scanner times out and misjudges the open port
                  as filtered. (In real-world UDP scanning without a protocol-
                  specific payload, silent open ports are indistinguishable
                  from filtered ports and reported as open|filtered.)
    """

    DEFAULT_PRESET_PORTS: Dict[int, PortState] = {
        53: PortState.OPEN,
        80: PortState.CLOSED,
        135: PortState.FILTERED,
        443: PortState.CLOSED,
        3306: PortState.OPEN,
    }

    # Simulated per-port processing latency (in seconds) for open services.
    OPEN_PORT_LATENCY: Dict[int, float] = {
        53: 0.08,    # DNS service response delay (80 ms)
        3306: 0.12,  # Simulated service reply delay (120 ms)
    }

    CLOSED_ICMP_LATENCY: float = 0.001  # Immediate kernel ICMP reply (1 ms)

    def __init__(
        self,
        ip_address: str = "127.0.0.1",
        preset_ports: Optional[Dict[int, PortState]] = None,
    ) -> None:
        self.ip_address = ip_address
        self.port_table: Dict[int, PortState] = (
            dict(preset_ports) if preset_ports is not None else dict(self.DEFAULT_PRESET_PORTS)
        )

    def get_preset_state(self, port: int) -> PortState:
        """Return the preset state for a port (unlisted ports default to closed)."""
        return self.port_table.get(port, PortState.CLOSED)

    def handle_udp_probe(
        self, packet: UDPProbePacket, timeout: float
    ) -> Optional[ProbeResponse]:
        """
        Process an incoming UDP probe packet under the scanner's timeout budget.

        Returns:
            ProbeResponse if a reply arrives before timeout expires;
            None if the packet is dropped or the reply exceeds timeout.
        """
        if packet.dst_ip != self.ip_address:
            # Unreachable host simulated as silent timeout
            time.sleep(timeout)
            return None

        state = self.get_preset_state(packet.dst_port)

        if state == PortState.CLOSED:
            delay = min(self.CLOSED_ICMP_LATENCY, timeout)
            time.sleep(delay)
            return ProbeResponse(
                response_type="ICMP_PORT_UNREACHABLE",
                detail="ICMP Type 3, Code 3 (Port Unreachable)",
                rtt_s=delay,
            )

        if state == PortState.FILTERED:
            # Firewall silently drops the packet; scanner waits until timeout.
            time.sleep(timeout)
            return None

        # Open port: service responds after its processing delay if within timeout.
        service_delay = self.OPEN_PORT_LATENCY.get(packet.dst_port, 0.08)
        if service_delay <= timeout:
            time.sleep(service_delay)
            return ProbeResponse(
                response_type="UDP_RESPONSE",
                detail="Application-layer UDP response received",
                rtt_s=service_delay,
            )

        # Timeout expired before the open service reply could arrive.
        time.sleep(timeout)
        return None


class UDPPortScanner:
    """Simple UDP port scanner supporting single-port and batch range scans."""

    def __init__(self, target_host: SimulatedTargetHost, src_ip: str = "127.0.0.1") -> None:
        self.target_host = target_host
        self.src_ip = src_ip

    def send_udp_probe(
        self, target_ip: str, port: int, timeout: float
    ) -> Tuple[Optional[ProbeResponse], float]:
        """Construct and send a UDP probe packet and measure elapsed time."""
        packet = UDPProbePacket(
            src_ip=self.src_ip,
            dst_ip=target_ip,
            dst_port=port,
        )
        start = time.perf_counter()
        response = self.target_host.handle_udp_probe(packet, timeout)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return response, elapsed_ms

    @staticmethod
    def determine_port_state(response: Optional[ProbeResponse]) -> PortState:
        """
        Determine port state from the probe response:
          - ICMP_PORT_UNREACHABLE -> closed
          - UDP_RESPONSE          -> open
          - None (timeout)        -> filtered
        """
        if response is None:
            return PortState.FILTERED
        if response.response_type == "ICMP_PORT_UNREACHABLE":
            return PortState.CLOSED
        if response.response_type == "UDP_RESPONSE":
            return PortState.OPEN
        return PortState.FILTERED

    def scan_port(self, target_ip: str, port: int, timeout: float = 0.5) -> ScanResult:
        """Probe a single UDP port and return its determined state."""
        response, elapsed_ms = self.send_udp_probe(target_ip, port, timeout)
        state = self.determine_port_state(response)
        resp_label = response.response_type if response else "TIMEOUT (No Response)"
        return ScanResult(
            port=port,
            state=state,
            response_type=resp_label,
            elapsed_ms=elapsed_ms,
        )

    def scan_range(
        self, target_ip: str, start_port: int, end_port: int, timeout: float = 0.5
    ) -> Tuple[List[ScanResult], float]:
        """Sequentially scan an inclusive range of UDP ports."""
        results: List[ScanResult] = []
        batch_start = time.perf_counter()
        for port in range(start_port, end_port + 1):
            results.append(self.scan_port(target_ip, port, timeout))
        total_elapsed_s = time.perf_counter() - batch_start
        return results, total_elapsed_s


def run_single_port_tests(scanner: UDPPortScanner, target_ip: str) -> None:
    """Execute Test Cases 1-3: single port scans on ports 53, 80, and 135."""
    print("=" * 72)
    print("TEST CASES 1-3: Single Port Scan (Target: 127.0.0.1, Timeout: 0.5 s)")
    print("=" * 72)
    print(f"{'Port':<8} {'Preset State':<14} {'Scanned State':<15} {'Response':<24} {'Time (ms)':>8}")
    print("-" * 72)
    for port in (53, 80, 135):
        preset = scanner.target_host.get_preset_state(port).value
        res = scanner.scan_port(target_ip, port, timeout=0.5)
        print(
            f"{res.port:<8} {preset:<14} {res.state.value:<15} "
            f"{res.response_type:<24} {res.elapsed_ms:>8.2f}"
        )
    print()


def run_batch_scan_test(
    scanner: UDPPortScanner, target_ip: str, timeout: float, label: str
) -> Tuple[float, Dict[int, str]]:
    """Execute a batch scan over ports 50-450 and report preset port outcomes."""
    print("=" * 72)
    print(f"{label} (Range: 50-450, Timeout: {timeout} s)")
    print("=" * 72)
    results, total_s = scanner.scan_range(target_ip, 50, 450, timeout=timeout)
    result_map = {r.port: r for r in results}

    # Also probe preset port 3306 separately so all 5 preset ports are verified.
    res_3306 = scanner.scan_port(target_ip, 3306, timeout=timeout)
    result_map[3306] = res_3306

    open_count = sum(1 for r in results if r.state == PortState.OPEN)
    closed_count = sum(1 for r in results if r.state == PortState.CLOSED)
    filtered_count = sum(1 for r in results if r.state == PortState.FILTERED)

    print(f"Scanned 401 ports (50-450) in {total_s:.3f} s")
    print(f"Range summary -> open: {open_count}, closed: {closed_count}, filtered: {filtered_count}")
    print("-" * 72)
    print(f"{'Port':<8} {'Scope':<12} {'Preset':<10} {'Detected':<10} {'Match':<15} {'Response'}")
    print("-" * 72)

    detected_summary: Dict[int, str] = {}
    for port, preset_state in scanner.target_host.port_table.items():
        res = result_map[port]
        scope = "50-450" if 50 <= port <= 450 else "extra(3306)"
        match = "YES" if res.state == preset_state else "NO (Misjudged)"
        detected_summary[port] = res.state.value
        print(
            f"{port:<8} {scope:<12} {preset_state.value:<10} "
            f"{res.state.value:<10} {match:<15} {res.response_type}"
        )
    print()
    return total_s, detected_summary


def run_timeout_benchmark(scanner: UDPPortScanner, target_ip: str) -> None:
    """Execute Section 6.2(3): test timeouts of 0.1 s, 0.5 s, and 2.0 s."""
    print("=" * 72)
    print("TIMEOUT IMPACT BENCHMARK (Range: 50-450 + Preset Port 3306)")
    print("=" * 72)
    print(
        f"{'Timeout (s)':<12} {'Scan Time (s)':<15} {'Preset Matches':<16} "
        f"{'Port 53':<10} {'Port 135':<10} {'Port 3306':<10}"
    )
    print("-" * 72)

    for timeout in (0.1, 0.5, 2.0):
        results, total_s = scanner.scan_range(target_ip, 50, 450, timeout=timeout)
        rmap = {r.port: r.state for r in results}
        rmap[3306] = scanner.scan_port(target_ip, 3306, timeout=timeout).state

        matches = sum(
            1 for p, st in scanner.target_host.port_table.items() if rmap[p] == st
        )
        print(
            f"{timeout:<12.2f} {total_s:<15.3f} {f'{matches}/5':<16} "
            f"{rmap[53].value:<10} {rmap[135].value:<10} {rmap[3306].value:<10}"
        )
    print()


def main() -> None:
    parser = argparse.ArgumentParser(description="Lab 5: Simulated UDP Port Scanner")
    parser.add_argument(
        "--mode",
        choices=["all", "single", "batch", "short-timeout", "timeout-bench"],
        default="all",
        help="Select which test suite to execute (default: all).",
    )
    args = parser.parse_args()

    target_ip = "127.0.0.1"
    target_host = SimulatedTargetHost(ip_address=target_ip)
    scanner = UDPPortScanner(target_host=target_host)

    if args.mode in ("all", "single"):
        run_single_port_tests(scanner, target_ip)
    if args.mode in ("all", "batch"):
        run_batch_scan_test(scanner, target_ip, timeout=0.5, label="TEST CASE 4: Batch Scanning")
    if args.mode in ("all", "short-timeout"):
        run_batch_scan_test(
            scanner, target_ip, timeout=0.05, label="TEST CASE 5: Short Timeout Test"
        )
    if args.mode in ("all", "timeout-bench"):
        run_timeout_benchmark(scanner, target_ip)


if __name__ == "__main__":
    main()