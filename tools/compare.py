"""Compares this archiver with the Rust one on made-up logins, and on any recordings given.

    python tools/compare.py RELIQUARY_ARCHIVER_EXE DATA_DIR [RECORDING...]

DATA_DIR is the game data that archiver was built with, its target/*/build/reliquary-archiver-*/out,
which tools/gen_data.py has to have been run on too.

Needs `blood`, and tools/golden built (cargo build --release in tools/golden). For each recording it
compares the commands that this and reliquary decode, and the exports of both archivers. Made-up
logins compare the optimizer's messages too. Everything
it writes goes to scratch/, which git ignores: real recordings hold a real account.
"""

import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "scratch" / "compare"
GOLDEN = ROOT / "tools" / "golden" / "target" / "release" / "golden.exe"
LOGINS = 6


def run(*command, cwd=ROOT):
    return subprocess.run([str(c) for c in command], cwd=cwd, capture_output=True, stdin=subprocess.DEVNULL, timeout=120)


def compare(rust, recording, name):
    problems = []
    theirs = run(GOLDEN, "commands", recording)
    ours = run(OUT / "dump.exe", recording)
    if theirs.returncode or ours.returncode:
        # Neither reads an empty file
        return [] if theirs.returncode and ours.returncode else ["only one can read it"]
    if theirs.stdout != ours.stdout:
        problems.append("the commands differ")

    if name.startswith("made"):
        sent = run(GOLDEN, "events", recording).stdout
        if not sent or sent != run(OUT / "dump.exe", "events", recording).stdout:
            problems.append("the optimizer's messages differ")

    exports = [OUT / f"{name}.rust.json", OUT / f"{name}.blood.json"]
    for export in exports:
        export.unlink(missing_ok=True)
    run(rust, "--headless", "--no-update", "--pcap", recording, exports[0])
    run(OUT / "rqa.exe", "--headless", "--no-update", "--pcap", recording, exports[1])
    written = [e.read_bytes() if e.exists() else None for e in exports]
    if written[0] != written[1]:
        problems.append("the exports differ")
    lines = len(theirs.stdout.splitlines())
    size = len(written[0]) if written[0] else 0
    print(f"{'DIFFERENT' if problems else 'same'}  {name}: {lines} commands, {size} bytes exported", flush=True)
    return problems


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    rust = Path(sys.argv[1]).resolve()
    OUT.mkdir(parents=True, exist_ok=True)
    run("blood", "pkg", "fetch")
    for entry, folder in [("rqa", ROOT), ("dump", ROOT / "tools" / "dump")]:
        built = run("blood", "build", "-o", OUT / f"{entry}.exe", cwd=folder)
        if built.returncode:
            sys.exit(built.stdout.decode() + built.stderr.decode())

    recordings = []
    for seed in range(1, LOGINS + 1):
        made = OUT / f"made{seed}.pcap"
        done = run(GOLDEN, "make", sys.argv[2], ROOT / "src" / "gen" / "keys.blood", made, seed)
        if done.returncode:
            sys.exit(done.stderr.decode())
        recordings.append((made, made.stem))
    recordings += [(Path(p).resolve(), f"{i}-{Path(p).stem}") for i, p in enumerate(sys.argv[3:])]

    with ThreadPoolExecutor(6) as pool:
        results = list(pool.map(lambda r: (r[1], compare(rust, *r)), recordings))
    different = [(name, problems) for name, problems in results if problems]
    for name, problems in different:
        print(f"{name}: {', '.join(problems)}")
    print(f"{len(results) - len(different)} of {len(results)} the same")
    sys.exit(1 if different else 0)


main()
