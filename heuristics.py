import os

SUSPICIOUS_PATHS = [
    "AppData",
    "Temp",
    "Roaming"
]

SYSTEM_PROCESS_NAMES = [
    "svchost.exe",
    "explorer.exe",
    "lsass.exe",
    "winlogon.exe"
]

def evaluate_process(process):
    score = 0
    reasons = []

    name = process['name'].lower()
    path = process['path']

    if any(p.lower() in path.lower() for p in SUSPICIOUS_PATHS):
        score += 3
        reasons.append("Running from suspicious directory")

    for sysname in SYSTEM_PROCESS_NAMES:
        if name != sysname and name.replace("0", "o") == sysname:
            score+= 4
            reasons.append("Mimics system process name")

    if process['ppid'] ==0:
        score += 2
        reasons.append("Unusual parent process")

    return score, reasons