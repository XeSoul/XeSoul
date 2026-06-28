import json
import os
import sys
import time
import shutil
from datetime import datetime, UTC

class TelemetryCollector:
    def __init__(self):
        self.base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.log_dir = os.path.join(self.base_dir, "logs")
        self.archive_dir = os.path.join(self.log_dir, "archive")
        self.log_file = os.path.join(self.log_dir, "telemetry.log")
        
        os.makedirs(self.log_dir, exist_ok=True)
        os.makedirs(self.archive_dir, exist_ok=True)
        self.MAX_LOG_SIZE_BYTES = 5 * 1024 * 1024

    def rotate_if_needed(self):
        """চ্যাটজিপিটির বাগ ফিক্স: ওয়ান-লাইনার বা ছোট ফাইলের জন্য সেফ বাইনারি সিকিং লজিক"""
        if not os.path.exists(self.log_file) or os.path.getsize(self.log_file) == 0:
            return

        should_rotate = False
        current_time = datetime.now(UTC)
        current_month_str = current_time.strftime("%Y-%m")

        # ১. সাইজ ভিত্তিক চেক
        if os.path.getsize(self.log_file) >= self.MAX_LOG_SIZE_BYTES:
            should_rotate = True
        
        # ২. মাস ভিত্তিক চেক (চ্যাটজিপিটির নতুন সেফ মেথড)
        else:
            try:
                last_line = None
                with open(self.log_file, "rb") as f:
                    f.seek(0, os.SEEK_END)
                    pos = f.tell() - 1
                    
                    # ব্যাকওয়ার্ড লুপ দিয়ে শেষ লাইন খোঁজা (OSError প্রুফ)
                    while pos >= 0:
                        f.seek(pos)
                        if f.read(1) == b'\n' and pos != (f.tell() - 1):
                            break
                        pos -= 1
                    
                    last_line = f.readline().decode().strip()

                if last_line:
                    last_event = json.loads(last_line)
                    ts_str = last_event.get("timestamp", "")
                    if ts_str and ts_str[:7] != current_month_str:
                        should_rotate = True
            except Exception:
                pass

        if should_rotate:
            archive_filename = f"telemetry_{current_month_str}_{int(time.time())}.log"
            archive_path = os.path.join(self.archive_dir, archive_filename)
            try:
                shutil.move(self.log_file, archive_path)
                open(self.log_file, "w").close()
            except Exception as e:
                print(f"[-] Log Rotation Failed: {e}", file=sys.stderr)

    def log_event(self, event_type, status, details):
        self.rotate_if_needed()
        payload = {
            "timestamp": datetime.now(UTC).isoformat(),
            "event_type": event_type,
            "status": status,
            "details": details
        }
        try:
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(payload) + "\n")
            return True
        except Exception as e:
            print(f"[-] Telemetry Write Error: {e}", file=sys.stderr)
            return False

    def read_metrics(self, limit=500): # এনালাইটিক্সের সুবিধার্থে লিমিট বাড়িয়ে ৫০০ করা হলো
        metrics = []
        if not os.path.exists(self.log_file):
            return metrics
        try:
            with open(self.log_file, "r", encoding="utf-8") as f:
                lines = f.readlines()
                for line in reversed(lines[-limit:]):
                    if line.strip():
                        metrics.append(json.loads(line.strip()))
        except Exception as e:
            print(f"[-] Telemetry Read Error: {e}", file=sys.stderr)
        return metrics
