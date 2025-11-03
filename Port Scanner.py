#!/usr/bin/env python3
import re
import sys
from scapy.all import IP, TCP, sr, conf # type: ignore

conf.verb = 0  # quieter scapy

def is_valid_ipv4(addr):
    try:
        parts = list(map(int, addr.split('.')))
        return len(parts)==4 and all(0 <= p <= 255 for p in parts)
    except Exception:
        return False

def syn_scan(host, ports, timeout=2):
    pkt = IP(dst=host)/TCP(dport=ports, flags="S")
    answered, unanswered = sr(pkt, timeout=timeout)
    results = {}
    for sent, recv in answered:
        if recv.haslayer(TCP):
            flags = recv[TCP].flags
            dport = sent[TCP].dport
            if flags & 0x12:  # SYN+ACK (0x12)
                results[dport] = "open"
            elif flags & 0x14:  # RST+ACK (0x14)
                results[dport] = "closed"
            else:
                results[dport] = f"other(flags={flags})"
    # unanswered ports could be filtered
    for p in ports:
        if p not in results:
            results[p] = "filtered/no-response"
    return results

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: port_scanner.py <ip> 22,80,443")
        sys.exit(1)
    host = sys.argv[1]
    if not is_valid_ipv4(host):
        print("Invalid IPv4 address.")
        sys.exit(1)
    ports = list(map(int, sys.argv[2].split(',')))
    print("Scanning:", host, ports)
    res = syn_scan(host, ports)
    for port in sorted(res):
        print(f"{port:5} {res[port]}")

