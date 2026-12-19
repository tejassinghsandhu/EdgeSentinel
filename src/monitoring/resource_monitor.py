import psutil
import time


class ResourceMonitor:

    def __init__(self):
        self.start_time = time.time()

    def get_metrics(self):

        cpu_usage = psutil.cpu_percent(interval=1)

        memory = psutil.virtual_memory()

        uptime = time.time() - self.start_time

        return {
            "cpu_percent": cpu_usage,
            "ram_percent": memory.percent,
            "ram_used_mb": round(memory.used / (1024 ** 2), 2),
            "ram_available_mb": round(memory.available / (1024 ** 2), 2),
            "uptime_seconds": round(uptime, 2)
        }


if __name__ == "__main__":

    monitor = ResourceMonitor()

    print("EdgeSentinel Resource Monitoring Started")
    print("Press Ctrl+C to stop.\n")

    try:
        while True:

            metrics = monitor.get_metrics()

            print("-" * 40)
            print(f"CPU Usage: {metrics['cpu_percent']}%")
            print(f"RAM Usage: {metrics['ram_percent']}%")
            print(f"RAM Used: {metrics['ram_used_mb']} MB")
            print(f"RAM Available: {metrics['ram_available_mb']} MB")
            print(f"Uptime: {metrics['uptime_seconds']} seconds")

            time.sleep(2)

    except KeyboardInterrupt:
        print("\nResource monitoring stopped.")
