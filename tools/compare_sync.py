"""Compares what both programs send over live sync: compare_sync.py RUST_EXE FILE.pcap...

Each reads the recording from stdin, the way a pipe from tcpdump would arrive, with one client
connected from the start and one that connects at the end. Only for made-up recordings.
"""

import base64
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QUIET = 1.5


class Client:
    """Just enough of a WebSocket client."""

    def __init__(self, port):
        self.messages = []
        self.last = time.time()
        self.socket = socket.create_connection(("127.0.0.1", port), timeout=5)
        key = base64.b64encode(os.urandom(16)).decode()
        self.socket.sendall(
            f"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
        )
        self.file = self.socket.makefile("rb")
        self.socket.settimeout(None)
        status = self.file.readline()
        assert b"101" in status, status
        while self.file.readline().strip():
            pass
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        try:
            while True:
                first, length = self.file.read(2)
                length &= 127
                if length == 126:
                    length = struct.unpack(">H", self.file.read(2))[0]
                elif length == 127:
                    length = struct.unpack(">Q", self.file.read(8))[0]
                body = self.file.read(length)
                if first & 15 == 1:
                    self.messages.append(json.loads(body))
                self.last = time.time()
        except (OSError, ValueError):
            pass

    def settle(self):
        self.last = time.time()
        while time.time() - self.last < QUIET:
            time.sleep(0.05)
        return self.messages


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def connect(port, process):
    for _ in range(200):
        try:
            return Client(port)
        except OSError:
            if process.poll() is not None:
                raise SystemExit("it exited early")
            time.sleep(0.05)
    raise SystemExit("nobody listens")


def run(command, recording):
    port = free_port()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        log = open(os.path.join(folder, "log"), "w+b")
        arguments = [a.replace("FOLDER", folder) for a in command]
        process = subprocess.Popen(
            arguments + ["--stream", "-p", str(port), "--pcap", "-", os.path.join(folder, "out.json")],
            stdin=subprocess.PIPE, stdout=log, stderr=log, cwd=folder,
        )
        try:
            early = connect(port, process)
            process.stdin.write(open(recording, "rb").read())
            process.stdin.flush()
            early.settle()
            late = connect(port, process)
            result = early.messages, late.settle()
            process.stdin.close()
            code = process.wait(60)
            written = os.path.exists(os.path.join(folder, "out.json"))
            return *result, written, code
        except BaseException:
            log.seek(0)
            print(log.read().decode(errors="replace")[-3000:])
            raise
        finally:
            process.kill()
            process.wait()
            log.close()


def without_times(value):
    """Drops when a message was sent."""
    if isinstance(value, dict):
        return {k: without_times(v) for k, v in value.items() if k not in ("timestamp", "time")}
    return [without_times(v) for v in value] if isinstance(value, list) else value


def main():
    rust = [sys.argv[1], "--headless", "--no-update", "--exit-after-capture", "--data-dir", "FOLDER"]
    blood = [os.path.join(HERE, "rqa.exe"), *rust[1:]]
    recordings = sys.argv[2:]
    with ThreadPoolExecutor(4) as pool:
        jobs = [(r, pool.submit(run, rust, r), pool.submit(run, blood, r)) for r in recordings]
        same = True
        for recording, *jobs in jobs:
            theirs, ours = (job.result() for job in jobs)
            name = os.path.basename(recording)
            for who, a, b in zip(("first client", "late client"), theirs, ours):
                kinds = [m.get("event") for m in a]
                if a == b:
                    print(f"{name} {who}: the same, {len(a)} messages")
                    continue
                same = same and without_times(a) == without_times(b)
                print(f"{name} {who}: {'only times differ' if without_times(a) == without_times(b) else 'DIFFERENT'}")
                print("  rust ", kinds[:12], "\n  blood", [m.get("event") for m in b][:12])
                for x, y in zip(a, b):
                    if x != y:
                        print("  rust ", json.dumps(x)[:300], "\n  blood", json.dumps(y)[:300])
                        break
            print(f"{name} wrote an export, exit code: rust {theirs[2:]}, blood {ours[2:]}")
    sys.exit(not same)


if __name__ == "__main__":
    main()
