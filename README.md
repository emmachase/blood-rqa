# rqa-blood

[reliquary-archiver](https://github.com/IceDynamix/reliquary-archiver), rewritten in [Blood](https://github.com/anomalyco/blood) as a trial. it reads Star Rail's network traffic while you log in and writes your relics, light cones, characters and materials to a json file for [Fribbels' optimizer](https://github.com/fribbels/hsr-optimizer).

it does what the Rust version does: the window with its settings, themes and backgrounds, live capture through [Npcap](https://npcap.com) or pktmon, recordings (`.pcap`, `.pcapng`, `.etl`, a pipe or stdin), live sync with the optimizer, warp history with pity and banner art, and updates. the export is the same, byte for byte.

## using it

```powershell
rqa.exe                                  # the window
rqa.exe --headless                       # no window: capture live, then log in to the game
rqa.exe --headless --pcap login.pcap     # read a recording
rqa.exe --help
```

it's Windows only. live capture needs Npcap, or administrator rights for pktmon.

## building

needs Blood 0.0.19 with its LLVM. `blood build` optimizes, `--dev` builds quicker. [Spectrin](https://github.com/emmachase/spectrin), which the window is made with, is a submodule.

```sh
git submodule update --init
blood pkg fetch
blood check && blood test
blood build -o rqa.exe
```

## how it fits together

| file | what it does |
| --- | --- |
| `src/pcap.blood`, `src/npcap.blood`, `src/pktmon.blood`, `src/capture.blood` | where frames come from: recordings, or the network |
| `src/frame.blood`, `src/kcp.blood`, `src/crypto.blood`, `src/sniffer.blood` | frames to the game's commands (what the reliquary crate does) |
| `src/merge.blood`, `src/stall.blood`, `src/accounts.blood`, `src/session.blood` | several sources and accounts at once, noticing a capture that got stuck |
| `src/database.blood`, `src/convert.blood`, `src/exporter.blood`, `src/export.blood` | commands to the export |
| `src/server.blood`, `src/events.blood` | live sync |
| `src/warps/` | warp history: the database, the game's history api, pity and odds, imports |
| `src/update.blood`, `src/web.blood` | updates, and https through Blood's own client |
| `src/gui/` | the window |
| `src/jxl/` | reads the warp art's JPEG XL |
| `src/gen/` | generated: message layouts, keys, game data, fonts |

the window is made with Spectrin. `state.blood` and `warp_state.blood` are what it knows, `view.blood` and the files it calls (`home`, `settings_sheet`, `warp_screen`, ...) declare what's on it from that, in `parts.blood`'s buttons and plates and Spectrin's widgets. what a press asks of the rest of the app goes into `App.orders`, and `host.blood` runs the loop that carries those out. `window_tests.blood` clicks through all of it without a window.

the only C is `native/crash.c`, which writes a crash log: Blood has no hook for a trap.

## working on the window

```powershell
blood build rqa.dev.main --dev -o scratch/rqa-dev.exe
cd spectrin; blood build sp.tool.main -o ../scratch/sp.exe; cd ..
$env:RQA_SCENE = "warp-screen"
scratch/sp.exe start scratch/rqa-dev.exe
scratch/sp.exe resize 1280 800
scratch/sp.exe shot out.png
scratch/sp.exe stop
```

`tools/dev` is the window on made-up states, with nothing captured, served or saved, for Spectrin's `sp` to look at and click through without opening one. `RQA_SCENE` names the state (they're in `src/gui/scenes.blood`), and `sp --help` has the rest. `RQA_WARP_ART` takes the banner art from a folder or an https address instead of hsr-warp-art's site, in the real app too.

## a new game version

both of these change with the game. point the first at a checkout of the new [reliquary](https://github.com/IceDynamix/reliquary) release:

```sh
python tools/gen_wire.py ../reliquary
python tools/gen_data.py
```

`BUILD` in `src/export.blood` is the reliquary-archiver version whose export this matches. it's 0.21.0 now, for game version 4.8.

## checking it against the Rust version

```sh
cd tools/golden && cargo build --release && cd ../..
python tools/compare.py path/to/reliquary-archiver.exe path/to/its/OUT_DIR [recordings...]
```

`tools/golden` takes its game data from `RQA_DATA`, or from the newest build in a `rqa-klin` checkout next to this one. it has to be the same data as the Rust build's, or the optimizer's messages differ.

makes up a few logins in the current version's format, runs both archivers on them and on any recordings you add, and compares the decoded commands and the exports byte for byte. `tools/replay_udp.py` sends a made-up login over a virtual switch to try live capture.

never commit a real recording or export, they hold a real account. `scratch/` is ignored for that.

## differences

what it does differently from the Rust version, on purpose or because Blood can't yet:

- a message with a damaged field that the export doesn't use is still read. the Rust version drops the whole message
- control packets and commands that are too short are errors rather than panics
- https is Blood's own client: TLS 1.3 and IPv4 only, no system proxy, and Blood calls it early and unaudited
- an update is checked against GitHub's sha-256 before it replaces anything
- the home cards scroll when they don't fit, the Rust version's cover the footer
- switches, the choices beside each other, the account picker and notices are Spectrin's own. a notice waits while it's pointed at, and can be swiped away
- a setting is flipped by pressing anywhere on its row, and Enter saves from anywhere in the pity dialog
- the port has its label above it, and says what's wrong right below
- several log lines can be selected at once
- the warp screen has dots for its pages, and in a wide window its history lists all the pulls it has (200), not 150
- a picked ticket shines right away
- light cone warps say 75/25, the Rust version calls them 50/50 too
- hints in empty fields are a bit brighter
- no `--snap`, `--scene` or test controller, `rqa.dev` and `sp` do what they're for

## license

MIT, like reliquary-archiver and reliquary, which this is a port of.
