
import psutil
import platform
from datetime import datetime


def get_system_snapshot():

    # Actual system resource information
    cpu_usage = psutil.cpu_percent(interval=0.5)

    memory = psutil.virtual_memory()

    # Collect running processes
    processes = []

    for process in psutil.process_iter(
        ['pid', 'name', 'username', 'memory_info']
    ):
        try:
            info = process.info

            if info['name']:
                memory_mb = 0

                if info['memory_info']:
                    memory_mb = round(
                        info['memory_info'].rss / (1024 * 1024), 2
                    )

                processes.append({
                    'PID': info['pid'],
                    'Process': info['name'],
                    'User': info['username'] or 'System',
                    'Memory (MB)': memory_mb
                })

        except (psutil.NoSuchProcess,
                psutil.AccessDenied,
                psutil.ZombieProcess):
            continue

    # Sort processes by memory consumption
    processes.sort(
        key=lambda item: item['Memory (MB)'],
        reverse=True
    )

    return {
        'timestamp': datetime.now().strftime(
            '%Y-%m-%d %H:%M:%S'
        ),
        'hostname': platform.node(),
        'operating_system': platform.system(),
        'cpu_usage': cpu_usage,
        'ram_usage': memory.percent,
        'ram_used_gb': round(
            memory.used / (1024 ** 3), 2
        ),
        'ram_total_gb': round(
            memory.total / (1024 ** 3), 2
        ),
        'process_count': len(processes),
        'processes': processes
    }
