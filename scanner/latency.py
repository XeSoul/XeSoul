import socket
import time
import sys
import os
from datetime import datetime, UTC

# ইমপোর্ট পাথ সেটআপ
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
try:
    from resolver.doh import DoHResolver
    from telemetry.collector import TelemetryCollector
except ImportError:
    sys.path.append(os.path.join(os.path.dirname(__file__), '..'))
    from resolver.doh import DoHResolver
    from telemetry.collector import TelemetryCollector

class GlobalLatencyScanner:
    def __init__(self):
        self.targets = ["google.com", "cloudflare.com", "github.com", "wikipedia.org"]
        self.resolver = DoHResolver()
        self.collector = TelemetryCollector()

    def measure_tcp_rtt(self, ip, port=443):
        try:
            start_time = time.time()
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2.5)
            sock.connect((ip, port))
            rtt = (time.time() - start_time) * 1000
            sock.close()
            return rtt
        except Exception:
            return None

    def scan_all(self):
        WHITE = '\033[1;37m'
        RED = '\033[1;31m'
        NC = '\033[0m'

        print(f"\n=========================================")
        print(f"{WHITE}      XeSoul Global Latency Scanner      {NC}")
        print(f"=========================================")
        
        fastest_target = None
        min_avg_rtt = float('inf')

        for target in self.targets:
            print(f"[*] Analyzing telemetry path for: {target}...", end="\r")
            
            dns_res = self.resolver.resolve_domain(target)
            
            if dns_res["status"] != "SUCCESS" or not dns_res["ips"]:
                print(f"{target:<16} {RED}[DNS_RESOLVE_FAILED]{NC}")
                # ফেইলর ইভেন্ট টেলিমেট্রিতে পাঠানো
                self.collector.log_event("LATENCY_SCAN", "FAILED", {"target": target, "reason": "DNS_RESOLVE_FAILED"})
                continue

            target_ip = dns_res["ips"][0]
            rtt_samples = []

            for _ in range(3):
                rtt = self.measure_tcp_rtt(target_ip)
                if rtt is not None:
                    rtt_samples.append(rtt)
                time.sleep(0.1)

            if rtt_samples:
                avg_rtt = sum(rtt_samples) / len(rtt_samples)
                min_rtt = min(rtt_samples)
                max_rtt = max(rtt_samples)
                
                target_metrics = {
                    "target": target,
                    "avg_rtt_ms": round(avg_rtt, 2),
                    "min_rtt_ms": round(min_rtt, 2),
                    "max_rtt_ms": round(max_rtt, 2),
                    "samples": len(rtt_samples)
                }

                # চ্যাটজিপিটির রুল অনুযায়ী সাকসেসফুল ডাটা লগে রাইট করা
                self.collector.log_event("LATENCY_SCAN", "SUCCESS", target_metrics)

                print(f"{target:<16} {WHITE}{round(avg_rtt, 1)} ms{NC}")

                if avg_rtt < min_avg_rtt:
                    min_avg_rtt = avg_rtt
                    fastest_target = target
            else:
                print(f"{target:<16} {RED}[TCP_CONNECT_TIMEOUT]{NC}")
                self.collector.log_event("LATENCY_SCAN", "FAILED", {"target": target, "reason": "TCP_CONNECT_TIMEOUT"})

        print(f"-----------------------------------------")
        if fastest_target:
            print(f"{WHITE}Fastest Target:{NC}")
            print(f"{RED}{fastest_target} ({round(min_avg_rtt, 1)} ms){NC}")
        print(f"-----------------------------------------")

if __name__ == "__main__":
    scanner = GlobalLatencyScanner()
    scanner.scan_all()
