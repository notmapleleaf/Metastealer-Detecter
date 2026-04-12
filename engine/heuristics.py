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

EXPECTED_PATHS = {
    "svchost.exe": "C:\\Windows\\System32\\svchost.exe",
    "explorer.exe": "C:\\Windows\\explorer.exe",
    "lsass.exe": "C:\\Windows\\System32\\lsass.exe",
    "winlogon.exe": "C:\\Windows\\System32\\winlogon.exe"
}

def evaluate_process(process):
    score = 0
    reasons = []

    name = process['name'].lower()
    path = process['path']

    #Running from suspicious directory
    if any(p.lower() in path.lower() for p in SUSPICIOUS_PATHS):
        score += 2
        reasons.append("Running from suspicious directory")

    #System process path validation
    if name in EXPECTED_PATHS:
        if not path.lower().endswith(EXPECTED_PATHS[name].lower()):
            score += 5
            reasons.append("System process running from unexpected path")

    #Mimicking system process name (Name spoofing)
    for sysname in SYSTEM_PROCESS_NAMES:
        if name != sysname and name.replace("0", "o") == sysname:
            score+= 4
            reasons.append("Mimics system process name")

    """
    #Unusual parent process
    if process['ppid'] ==0:
        score += 2
        reasons.append("Unusual parent process")
    """

    return score, reasons
