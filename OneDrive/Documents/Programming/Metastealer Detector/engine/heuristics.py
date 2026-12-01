"""Scoring heuristics for spotting processes that masquerade as Windows ones.

``evaluate_process`` is a pure function (dict in, score and reasons out), so it
is easy to unit test without touching real processes.
"""
import ntpath
import re

from rapidfuzz import fuzz

# --- Configuration -----------------------------------------------------------

# Directory fragments (lowercase, backslash-separated, no drive) and their
# weights. Matching is done on whole path components, not raw substrings.
SUSPICIOUS_DIRS = {
    r"\appdata\local\temp": 2,
    r"\windows\temp": 2,
    r"\users\public": 2,
    r"\downloads": 2,
    r"\appdata\roaming": 1,
    r"\programdata": 1,
}

# Legitimate locations (drive stripped, lowercase) for core system binaries.
EXPECTED_PATHS = {
    "svchost.exe": {r"\windows\system32\svchost.exe", r"\windows\syswow64\svchost.exe"},
    "explorer.exe": {r"\windows\explorer.exe"},
    "lsass.exe": {r"\windows\system32\lsass.exe"},
    "winlogon.exe": {r"\windows\system32\winlogon.exe"},
    "csrss.exe": {r"\windows\system32\csrss.exe"},
    "services.exe": {r"\windows\system32\services.exe"},
    "smss.exe": {r"\windows\system32\smss.exe"},
    "wininit.exe": {r"\windows\system32\wininit.exe"},
    "spoolsv.exe": {r"\windows\system32\spoolsv.exe"},
    "taskhostw.exe": {r"\windows\system32\taskhostw.exe"},
    "dwm.exe": {r"\windows\system32\dwm.exe"},
    "runtimebroker.exe": {r"\windows\system32\runtimebroker.exe"},
}

SYSTEM_PROCESS_NAMES = list(EXPECTED_PATHS)

# Only parents that stay alive are listed (smss/userinit exit after launching
# children, so winlogon/explorer/csrss parents can't be checked reliably).
EXPECTED_PARENTS = {
    "svchost.exe": {"services.exe", "msmpeng.exe"},
    "lsass.exe": {"wininit.exe"},
    "services.exe": {"wininit.exe"},
    "spoolsv.exe": {"services.exe"},
}

# Look-alike characters used to fake system names (leetspeak + Cyrillic).
CHAR_SUBS = {
    "0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "@": "a", "$": "s",
    "а": "a", "е": "e", "о": "o", "р": "p",
    "с": "c", "х": "x", "і": "i", "ѕ": "s",
}

SIMILARITY_THRESHOLD = 82

DOUBLE_EXTENSION = re.compile(
    r"\.(pdf|docx?|xlsx?|txt|jpe?g|png|zip|rar)\.(exe|scr|com)$|\.exe\.exe$"
)

# --- Helpers -----------------------------------------------------------------


def normalize_path(path):
    """Lowercase, unify separators and strip the drive letter."""
    p = ntpath.normpath(path.replace("/", "\\")).lower()
    return ntpath.splitdrive(p)[1]


def normalize_name(name):
    name = name.strip().rstrip(". ")
    for fake, real in CHAR_SUBS.items():
        name = name.replace(fake, real)
    return name.replace("rn", "m")


def is_similar(name):
    """Return (spoofed, system_name, similarity) for a process name."""
    name = name.lower()
    if name in SYSTEM_PROCESS_NAMES:  # exact match is the genuine name
        return False, None, 0
    normalized = normalize_name(name)
    for sysname in SYSTEM_PROCESS_NAMES:
        similarity = fuzz.ratio(normalized, sysname)
        # Normalized == sysname means a look-alike character trick (100%).
        if similarity > SIMILARITY_THRESHOLD:
            return True, sysname, round(similarity)
    return False, None, 0


def _suspicious_dir_hits(path):
    p = normalize_path(path) + "\\"
    return [(frag, w) for frag, w in SUSPICIOUS_DIRS.items() if frag + "\\" in p]


# --- Main entry point --------------------------------------------------------


def evaluate_process(process):
    """Score a process dict. Higher means more suspicious."""
    score = 0
    reasons = []

    name = (process.get("name") or "").lower()
    path = process.get("path")
    parent = (process.get("parent_name") or "").lower() or None

    if path is None:
        score += 1
        reasons.append("Executable path unreadable (access denied or hidden)")
    else:
        hits = _suspicious_dir_hits(path)
        if hits:
            score += max(w for _, w in hits)
            reasons.append("Running from suspicious directory: " + hits[0][0])

        if name in EXPECTED_PATHS and normalize_path(path) not in EXPECTED_PATHS[name]:
            score += 5
            reasons.append("System process running from unexpected path")

    if name in EXPECTED_PARENTS and parent and parent not in EXPECTED_PARENTS[name]:
        score += 4
        reasons.append(f"Unexpected parent process: {parent}")

    spoofed, sysname, similarity = is_similar(name)
    if spoofed:
        score += 4
        reasons.append(f"Mimics {sysname} (similarity: {similarity}%)")

    if DOUBLE_EXTENSION.search(name):
        score += 3
        reasons.append("Double file extension")

    return score, reasons
