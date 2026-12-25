"""Turns a .pcap into the .etl recording pktmon would have made of it: make_etl.py FILE.pcap OUT.etl

Every packet goes in, the game's or not, as when pktmon runs without filters. It writes pktmon's own
packet events to a private trace session, which takes no administrator rights.
"""

import ctypes as c
import os
import struct
import sys
import time
import uuid

PROVIDER = uuid.UUID("4d4f80d9-c8bd-4d73-bb5b-19c90402c5ac").bytes_le
PRIVATE_IN_PROCESS_FILE = 0x800 | 0x20000 | 0x1
advapi = c.WinDLL("advapi32")


class Data(c.Structure):
    _fields_ = [("address", c.c_uint64), ("size", c.c_uint32), ("reserved", c.c_uint32)]


def check(code, what):
    if code:
        raise SystemExit(f"{what}: {c.FormatError(code)}")


def packets(path):
    data = open(path, "rb").read()
    order = "<" if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    at = 24
    while at + 16 <= len(data):
        length = struct.unpack_from(order + "I", data, at + 8)[0]
        yield data[at + 16 : at + 16 + length]
        at += 16 + length


def main():
    source, target = sys.argv[1], os.path.abspath(sys.argv[2])
    if os.path.exists(target):
        os.remove(target)
    guid = c.create_string_buffer(PROVIDER, 16)
    provider = c.c_uint64()
    check(advapi.EventRegister(guid, None, None, c.byref(provider)), "EventRegister")

    # EVENT_TRACE_PROPERTIES, then the session's name and the file's
    size, name_at, file_at = 120 + 256 + 1024, 120, 120 + 256
    p = c.create_string_buffer(size)
    struct.pack_into("<IIQQ", p, 0, size, 0, 0, 0)
    p[24:40] = PROVIDER
    struct.pack_into("<II", p, 40, 1, 0x20000)
    struct.pack_into("<IIIIIIi", p, 48, 256, 8, 64, 0, PRIVATE_IN_PROCESS_FILE, 1, 0)
    struct.pack_into("<II", p, 112, file_at, name_at)
    wide = target.encode("utf-16-le")
    p[file_at : file_at + len(wide)] = wide
    session = c.c_uint64()
    check(advapi.StartTraceW(c.byref(session), "rqa-make-etl", p), "StartTrace")
    check(advapi.EnableTraceEx2(session, guid, 1, 4, c.c_uint64(0x10), c.c_uint64(0), 0, None), "EnableTraceEx2")

    descriptor = struct.pack("<HBBBBHQ", 160, 0, 0, 4, 0, 0, 0x10)
    written = 0
    for i, frame in enumerate(packets(source)):
        head = struct.pack("<QHHHHHHHIIHH", i, 1, 1, 1, 1, 7, 1, 1, 0, 0, len(frame), len(frame))
        parts = [c.create_string_buffer(head, len(head)), c.create_string_buffer(frame, len(frame))]
        data = (Data * 2)(*(Data(c.addressof(b), len(b), 0) for b in parts))
        code = advapi.EventWrite(provider, descriptor, 2, data)
        while code == 8:  # the session's buffers are full
            time.sleep(0.01)
            code = advapi.EventWrite(provider, descriptor, 2, data)
        check(code, "EventWrite")
        written += 1
    check(advapi.ControlTraceW(session, None, p, 1), "ControlTrace")
    advapi.EventUnregister(provider)
    print(f"{written} packets written")


if __name__ == "__main__":
    main()
