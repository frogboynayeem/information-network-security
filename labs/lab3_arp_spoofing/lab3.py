class ARPPacket:
    """A simple ARP packet used by the network simulation."""

    def __init__(self, sender_ip, sender_mac, target_ip, target_mac, packet_type):
        packet_type = packet_type.lower().strip()
        if packet_type not in ("request", "reply"):
            raise ValueError("Packet type must be 'request' or 'reply'.")

        self.sender_ip = sender_ip
        self.sender_mac = sender_mac.lower()
        self.target_ip = target_ip
        self.target_mac = target_mac.lower()
        self.packet_type = packet_type

    def is_gratuitous(self):
        return self.sender_ip == self.target_ip


class ARPCacheTable:
    """Stores IP-to-MAC address mappings for one host."""

    def __init__(self, host_name):
        self.host_name = host_name
        self.entries = {}

    def add_entry(self, ip, mac):
        self.entries[ip] = mac.lower()

    def update_entry(self, ip, mac):
        old_mac = self.entries.get(ip)
        self.entries[ip] = mac.lower()
        return old_mac

    def query_entry(self, ip):
        return self.entries.get(ip)

    def clear_cache(self):
        self.entries.clear()

    def show_table(self):
        print("  [" + self.host_name + " ARP Cache]")
        if not self.entries:
            print("    <empty>")
            return

        for ip in sorted(self.entries):
            print("    " + ip.ljust(15) + " -> " + self.entries[ip])


class NetworkHost:
    """Represents a host that can receive and answer ARP packets."""

    def __init__(self, name, ip, mac):
        self.name = name
        self.ip = ip
        self.mac = mac.lower()
        self.arp_cache = ARPCacheTable(name)

    def process_arp_packet(self, packet):
        # This lab simulation learns the sender mapping before handling the packet.
        old_mac = self.arp_cache.update_entry(packet.sender_ip, packet.sender_mac)

        if old_mac is None:
            action = "added"
        elif old_mac != packet.sender_mac:
            action = "changed"
        else:
            action = "refreshed"

        print("  " + self.name + " received ARP " + packet.packet_type +
              ": " + packet.sender_ip + " is at " + packet.sender_mac +
              " (" + action + ")")

        # Reply only when the request is asking for this host's IP address.
        if packet.packet_type == "request" and packet.target_ip == self.ip:
            return ARPPacket(
                self.ip, self.mac,
                packet.sender_ip, packet.sender_mac,
                "reply"
            )

        return None


def run_tests():
    host_a = NetworkHost("Host_A", "192.168.1.100", "00:1a:2b:3c:4d:5e")
    gateway = NetworkHost("Gateway", "192.168.1.1", "aa:bb:cc:dd:ee:ff")

    print("Initial state")
    host_a.arp_cache.show_table()

    # Test 1: Host_A sends a request and the gateway replies.
    print("\nTest 1: Normal ARP request and reply")
    request = ARPPacket(
        host_a.ip, host_a.mac,
        gateway.ip, "ff:ff:ff:ff:ff:ff",
        "request"
    )
    reply = gateway.process_arp_packet(request)
    assert reply is not None
    host_a.process_arp_packet(reply)
    host_a.arp_cache.show_table()
    assert host_a.arp_cache.query_entry(gateway.ip) == gateway.mac
    print("  Result: PASS - gateway address was added to Host_A's cache.")

    # Test 2: A forged reply claims to be from the gateway.
    print("\nTest 2: ARP spoofing")
    forged_reply = ARPPacket(
        gateway.ip, "11:22:33:44:55:66",
        host_a.ip, host_a.mac,
        "reply"
    )
    host_a.process_arp_packet(forged_reply)
    host_a.arp_cache.show_table()
    assert host_a.arp_cache.query_entry(gateway.ip) == "11:22:33:44:55:66"
    print("  Result: PASS - the gateway entry was replaced by the forged MAC.")

    # Test 3: A gratuitous ARP announces an address without a request.
    print("\nTest 3: Gratuitous ARP")
    gratuitous_packet = ARPPacket(
        "192.168.1.2", "aa:aa:aa:bb:bb:bb",
        "192.168.1.2", "ff:ff:ff:ff:ff:ff",
        "request"
    )
    assert gratuitous_packet.is_gratuitous()
    response = host_a.process_arp_packet(gratuitous_packet)
    assert response is None
    host_a.arp_cache.show_table()
    assert host_a.arp_cache.query_entry("192.168.1.2") == "aa:aa:aa:bb:bb:bb"
    print("  Result: PASS - the announced address was added without a reply.")

    # Test 4: The last of three replies for the same IP remains in the cache.
    print("\nTest 4: Repeated ARP overwrite")
    mac_addresses = [
        "de:ad:be:ef:00:01",
        "de:ad:be:ef:00:02",
        "de:ad:be:ef:00:03"
    ]

    for mac in mac_addresses:
        packet = ARPPacket(
            gateway.ip, mac,
            host_a.ip, host_a.mac,
            "reply"
        )
        host_a.process_arp_packet(packet)

    host_a.arp_cache.show_table()
    assert host_a.arp_cache.query_entry(gateway.ip) == mac_addresses[-1]
    print("  Result: PASS - the last MAC address is kept in the cache.")

    print("\nAll four tests passed.")


if __name__ == "__main__":
    run_tests()
