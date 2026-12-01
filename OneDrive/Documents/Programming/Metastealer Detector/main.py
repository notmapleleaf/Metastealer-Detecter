import argparse
import json
import logging
import os
import sys
import time

from engine.heuristics import evaluate_process
from scanner.process_scanner import get_processes
from utils.hashing import calculate_hash, load_ioc_hashes

log = logging.getLogger("metastealer-detector")

IOC_SCORE = 10


def scan_once(threshold, ioc_hashes, seen, as_json):
    """Scan all processes once; report new ones scoring >= threshold."""
    for process in get_processes():
        score, reasons = evaluate_process(process)

        if ioc_hashes and process["path"]:
            digest = calculate_hash(process["path"])
            if digest in ioc_hashes:
                score += IOC_SCORE
                reasons.append(f"SHA-256 matches known-bad hash ({digest[:12]}...)")

        if score < threshold:
            continue

        # create_time distinguishes a new process from a reused PID.
        identifier = (process["pid"], process["create_time"])
        if identifier in seen:
            continue
        seen.add(identifier)

        if as_json:
            print(json.dumps({**process, "score": score, "reasons": reasons}))
        else:
            print("\n[!] Suspicious process detected")
            print(f"PID: {process['pid']}  (parent: {process['parent_name']})")
            print(f"Name: {process['name']}")
            print(f"Path: {process['path']}")
            print(f"Score: {score}")
            print("Reasons:")
            for r in reasons:
                print(f" - {r}")


def main():
    parser = argparse.ArgumentParser(description="Live suspicious-process monitor (Windows).")
    parser.add_argument("--once", action="store_true", help="scan once and exit")
    parser.add_argument("--interval", type=float, default=5, help="seconds between scans (default 5)")
    parser.add_argument("--threshold", type=int, default=4, help="minimum score to report (default 4)")
    parser.add_argument("--ioc", metavar="FILE", help="file of known-bad SHA-256 hashes")
    parser.add_argument("--json", action="store_true", help="print findings as JSON lines")
    parser.add_argument("--allow-non-windows", action="store_true", help="run on non-Windows (for testing)")
    args = parser.parse_args()

    if os.name != "nt" and not args.allow_non_windows:
        sys.exit("This tool targets Windows. Use --allow-non-windows to override.")

    ioc_hashes = load_ioc_hashes(args.ioc) if args.ioc else set()
    seen = set()

    if not args.once:
        log.warning("Starting live monitoring (Ctrl+C to stop)...")
    try:
        while True:
            scan_once(args.threshold, ioc_hashes, seen, args.json)
            if args.once:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        log.warning("Stopped.")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    main()
