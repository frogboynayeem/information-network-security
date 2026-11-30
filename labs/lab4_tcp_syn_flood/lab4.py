"""Lab 4: TCP State Machine and SYN Flood Attack Simulation."""

from dataclasses import dataclass
from enum import Enum
from typing import Optional


class TCPState(Enum):
    LISTEN = "LISTEN"
    SYN_RCVD = "SYN_RCVD"
    ESTABLISHED = "ESTABLISHED"
    CLOSED = "CLOSED"


@dataclass
class TCPPacket:
    src_ip: str
    src_port: int
    flag: str  # "SYN", "SYN+ACK", "ACK", or "FIN"

    @property
    def client_id(self) -> str:
        return f"{self.src_ip}:{self.src_port}"


class TCPServer:
    """TCP server with bounded half-open (SYN_RCVD) and full (ESTABLISHED) queues."""

    def __init__(self, max_half_open: int = 5, max_full_open: int = 10) -> None:
        self.state = TCPState.LISTEN
        self.max_half_open = max_half_open
        self.max_full_open = max_full_open
        # dict preserves insertion order in Python 3.7+
        self.half_open_queue: dict[str, TCPState] = {}
        self.full_connection_queue: dict[str, TCPState] = {}

    def process_packet(self, packet: TCPPacket) -> tuple[bool, Optional[TCPPacket]]:
        """Handle SYN, ACK, and FIN packets and apply TCP state transitions."""
        cid = packet.client_id
        flag = packet.flag.upper()

        if flag == "SYN":
            # Drop SYN when half-open queue is full (SYN flood overflow)
            if len(self.half_open_queue) >= self.max_half_open:
                print(f"[DROP] SYN from {cid}: half-open queue full ({len(self.half_open_queue)}/{self.max_half_open})")
                return False, None

            # State transition: LISTEN -> SYN_RCVD
            self.half_open_queue[cid] = TCPState.SYN_RCVD
            print(f"[SYN]  {cid}: LISTEN -> SYN_RCVD (half-open {len(self.half_open_queue)}/{self.max_half_open}) | reply: SYN+ACK")
            return True, TCPPacket("192.168.1.10", 80, "SYN+ACK")

        if flag == "ACK":
            # Reject ACK if no half-open entry exists (e.g. earlier SYN was dropped)
            if cid not in self.half_open_queue:
                print(f"[REJECT] ACK from {cid}: not in half-open queue")
                return False, None
            if len(self.full_connection_queue) >= self.max_full_open:
                print(f"[DROP] ACK from {cid}: full connection queue full")
                return False, None

            # State transition: SYN_RCVD -> ESTABLISHED
            del self.half_open_queue[cid]
            self.full_connection_queue[cid] = TCPState.ESTABLISHED
            print(f"[ACK]  {cid}: SYN_RCVD -> ESTABLISHED (full {len(self.full_connection_queue)}/{self.max_full_open})")
            return True, None

        if flag == "FIN":
            if cid not in self.full_connection_queue:
                print(f"[IGNORE] FIN from {cid}: not in full connection queue")
                return False, None

            # State transition: ESTABLISHED -> CLOSED
            del self.full_connection_queue[cid]
            print(f"[FIN]  {cid}: ESTABLISHED -> CLOSED (removed; full {len(self.full_connection_queue)}/{self.max_full_open})")
            return True, None

        return False, None

    def show_queues(self, label: str) -> None:
        print(f"--- {label} ---")
        print(f"  Half-open queue ({len(self.half_open_queue)}/{self.max_half_open}):")
        for cid, st in self.half_open_queue.items():
            print(f"    {cid:<20} {st.value}")
        if not self.half_open_queue:
            print("    (empty)")
        print(f"  Full connection queue ({len(self.full_connection_queue)}/{self.max_full_open}):")
        for cid, st in self.full_connection_queue.items():
            print(f"    {cid:<20} {st.value}")
        if not self.full_connection_queue:
            print("    (empty)")
        print()


def run_tests() -> None:
    # Test 1: Normal three-way handshake
    print("=== Test 1: Normal Three-Way Handshake ===")
    s1 = TCPServer(max_half_open=5, max_full_open=10)
    ok_syn, reply = s1.process_packet(TCPPacket("10.0.0.1", 50001, "SYN"))
    assert ok_syn and reply is not None and reply.flag == "SYN+ACK"
    ok_ack, _ = s1.process_packet(TCPPacket("10.0.0.1", 50001, "ACK"))
    s1.show_queues("After Test 1")
    assert ok_ack and len(s1.half_open_queue) == 0
    assert s1.full_connection_queue["10.0.0.1:50001"] == TCPState.ESTABLISHED

    # Test 2: Half-open queue filling (3 SYNs, no ACK)
    print("=== Test 2: Half-Open Queue Filling ===")
    s2 = TCPServer(max_half_open=5, max_full_open=10)
    for i in range(1, 4):
        s2.process_packet(TCPPacket(f"10.0.1.{i}", 40000 + i, "SYN"))
    s2.show_queues("After Test 2")
    assert len(s2.half_open_queue) == 3
    assert all(st == TCPState.SYN_RCVD for st in s2.half_open_queue.values())

    # Test 3: Queue saturation test (6 SYNs, no ACK)
    print("=== Test 3: Queue Saturation Test ===")
    s3 = TCPServer(max_half_open=5, max_full_open=10)
    accepted = [s3.process_packet(TCPPacket(f"198.51.100.{i}", 60000 + i, "SYN"))[0] for i in range(1, 7)]
    s3.show_queues("After Test 3")
    assert accepted == [True, True, True, True, True, False]
    assert len(s3.half_open_queue) == 5

    # Test 4: A normal connection attempt is dropped when the half-open queue is full.
    # Since the SYN is dropped, the server sends no SYN+ACK and the client sends no ACK.
    print("=== Test 4: Normal Connection Attempt at Saturation ===")
    ok_syn, reply = s3.process_packet(TCPPacket("10.0.0.99", 51234, "SYN"))
    s3.show_queues("After Test 4")
    assert not ok_syn and reply is None
    assert len(s3.half_open_queue) == 5 and len(s3.full_connection_queue) == 0

    # Test 5: Connection release test (FIN on established connection)
    print("=== Test 5: Connection Release Test ===")
    s5 = TCPServer(max_half_open=5, max_full_open=10)
    s5.process_packet(TCPPacket("10.0.0.2", 50002, "SYN"))
    s5.process_packet(TCPPacket("10.0.0.2", 50002, "ACK"))
    s5.show_queues("Before FIN")
    ok_fin, _ = s5.process_packet(TCPPacket("10.0.0.2", 50002, "FIN"))
    s5.show_queues("After FIN")
    assert ok_fin and len(s5.full_connection_queue) == 0

    print("All 5 standard test cases passed.")


if __name__ == "__main__":
    run_tests()