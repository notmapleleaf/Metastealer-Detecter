from scanner.process_scanner import get_processes
from engine.heuristics import evaluate_process
import time

def main():
    print("Starting Live Monitoring...")
    seen = set()

    while True:
        processes= get_processes()
        for process in processes:
            score, reasons = evaluate_process(process)

            if score >= 4:
                identifier = (process['pid'],process['path'])
                if identifier not in seen:
                    seen.add(identifier)
                    print("\n[!] Suspicious Process Detected")
                    print(f"PID: {process['pid']}")
                    print(f"Name: {process['name']}")
                    print(f"Path: {process['path']}")
                    print(f"Score: {score}")
                    print("Reasons:")
                    for r in reasons:
                        print(f" - {r}")
        time.sleep(5) #Sleep for 5 seconds before next scan

if __name__ == '__main__':
    main()
    