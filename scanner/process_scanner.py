import psutil

def get_processes():
    processes = []
    for process in psutil.process_iter(['pid','name','exe']):
        try:
            process_info = process.info
            
            if process_info['exe'] is None:
                continue

            processes.append({
                "pid": process_info['pid'],
                "name": process_info['name'],
                "path": process_info['exe'],
                "ppid": process.ppid()
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    return processes
