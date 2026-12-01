"""SHA-256 helpers and IOC (known-bad hash) list loading."""
import hashlib


def calculate_hash(filepath):
    """Return the SHA-256 hex digest of a file, or None if it can't be read."""
    sha256 = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            while chunk := f.read(65536):
                sha256.update(chunk)
        return sha256.hexdigest()
    except OSError:
        return None


def load_ioc_hashes(filepath):
    """Load a text file of SHA-256 hashes (one per line, '#' comments allowed)."""
    hashes = set()
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip().lower()
            if len(line) == 64 and all(c in "0123456789abcdef" for c in line):
                hashes.add(line)
    return hashes
