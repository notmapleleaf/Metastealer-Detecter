# Metastealer-Detector

A small Windows process monitor that flags processes **masquerading as core system
processes** — a common trick of info-stealers. It polls running processes, scores each
one with simple heuristics, and reports anything at or above a threshold.

> This is a heuristic triage tool, not an antivirus. It is not specific to any one malware
> family and will miss stealers that don't hide behind a system-process disguise.

## What it checks

| Check | Score |
|---|---|
| System binary (`svchost.exe`, `lsass.exe`, ...) running from the wrong path | +5 |
| System binary with the wrong parent (e.g. `lsass.exe` not started by `wininit.exe`) | +4 |
| Name imitates a system process (leetspeak, Cyrillic look-alikes, `rn`→`m`, fuzzy match) | +4 |
| Double extension (`invoice.pdf.exe`) | +3 |
| Runs from Temp / Downloads / Public | +2 |
| Runs from Roaming / ProgramData | +1 |
| Executable path unreadable | +1 |
| SHA-256 matches your IOC list (`--ioc`) | +10 |

Default alert threshold is **4**. Weak signals alone (e.g. running from Temp) stay quiet.

## Usage

```
pip install -r requirements.txt
python main.py                      # live monitoring, every 5 s
python main.py --once --json        # one scan, JSON lines output
python main.py --threshold 3 --interval 2
python main.py --ioc bad_hashes.txt # one SHA-256 per line, '#' comments allowed
```

Run as Administrator for best visibility; otherwise protected processes show an
unreadable path.

## Project layout

```
main.py                   CLI and monitoring loop
scanner/process_scanner.py  process snapshot (psutil)
engine/heuristics.py        scoring rules (pure, unit tested)
utils/hashing.py            SHA-256 + IOC list loading
tests/                      pytest suite
```

## Tests

```
pip install pytest
python -m pytest
```

## Known limitations / ideas

- Windows only. No kernel-level visibility, so it can't see process hollowing or injection.
- No signature (Authenticode) verification yet.
- Possible additions: non-browser processes touching browser credential stores,
  connections to Telegram/Discord webhooks, YARA scanning, persistence checks.
