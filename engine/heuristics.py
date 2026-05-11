import os
from rapidfuzz import fuzz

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

CHAR_SUBS = {
    "0":"o",
    "1":"l",
    "3":"e",
    "5":"s",
    "7":"t",
    "@":"a",
    "$":"s"
}

EXPECTED_PATHS = {
    "svchost.exe": "C:\\Windows\\System32\\svchost.exe",
    "explorer.exe": "C:\\Windows\\explorer.exe",
    "lsass.exe": "C:\\Windows\\System32\\lsass.exe",
    "winlogon.exe": "C:\\Windows\\System32\\winlogon.exe"
}

def normalize_name(name):
        for fake, real in CHAR_SUBS.items():
            name = name.replace(fake,real)
        return name
    
def is_similar(name):
    normalized = normalize_name(name)
    for sysname in SYSTEM_PROCESS_NAMES:
        similarity = fuzz.ratio(normalized, sysname)
        if normalized != sysname and similarity > 82:
            return True, sysname, similarity
    return False, None, 0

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
    spoofed, sysname, similarity = is_similar(name)
    if spoofed:
            score += 4
            reasons.append(f"Mimics {sysname} (Similarity: {similarity}%)")

    return score, reasons
