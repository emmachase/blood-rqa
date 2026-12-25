"""Sends a recording's UDP packets again over a network this computer is on, to try live capture.

Only for made-up recordings (tools/golden), and best on a virtual switch, where they don't leave
the computer: replay_udp.py FILE.pcap LOCAL_ADDRESS BROADCAST_ADDRESS
"""

import socket
import struct
import sys
import time


def datagrams(path):
    data = open(path, "rb").read()
    order = "<" if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    at = 24
    while at + 16 <= len(data):
        length = struct.unpack_from(order + "I", data, at + 8)[0]
        frame = data[at + 16 : at + 16 + length]
        at += 16 + length
        if frame[12:14] == b"\x08\x00" and frame[23] == 17:
            udp = 14 + (frame[14] & 15) * 4
            source, target, size = struct.unpack_from(">HHH", frame, udp)
            yield source, target, frame[udp + 8 : udp + size]


def main():
    path, local, broadcast = sys.argv[1:]
    sockets = {}
    sent = 0
    for source, target, payload in datagrams(path):
        if source not in sockets:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.bind((local, source))
            sockets[source] = s
        sockets[source].sendto(payload, (broadcast, target))
        sent += 1
        time.sleep(0.001)
    print(f"{sent} packets sent")


main()
