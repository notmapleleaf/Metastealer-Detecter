import hashlib
from scanner.process_scanner import get_processes

def calculate_hash(filepath):
    sha256 = hashlib.sha256()
    try:
        with open(filepath, 'rb') as f:
            while chunk := f.read(4096):
                sha256.update(chunk)
            
        return sha256.hexdigest()
    
    except Exception:
        return None

processes = get_processes()
for process in processes:
    file_hash = calculate_hash(process['path'])

