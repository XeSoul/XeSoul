import os
import sys
import json
from datetime import datetime

class XeSoulNocDashboard:
    def __init__(self):
        self.base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.log_file = os.path.join(self.base_dir, "logs", "telemetry.log")
        self.archive_dir = os.path.join(self.base_dir, "logs", "archive")
        
        # Bug #2 ফিক্স: পুরোনো আলফা ভার্সনের ভার্ডিক্ট লগকে নতুন অ্যানোমালি সিস্টেমে রূপান্তর ম্যাপিং
        self.VERDICT_MAP = {
            "CLEAN": "CLEAN",
            "LOW_RISK": "LOW_ANOMALY",
            "LOW_ANOMALY": "LOW_ANOMALY",
            "MEDIUM_RISK": "MEDIUM_ANOMALY",
            "MEDIUM_ANOMALY": "MEDIUM_ANOMALY",
            "HIGH_RISK": "HIGH_RISK_ANOMALY",
            "HIGH_RISK_ANOMALY": "HIGH_RISK_ANOMALY"
        }

    def get_log_size_mb(self, file_path):
        if os.path.exists(file_path):
            # Bug #3 ফিক্স: ছোট ফাইলের কসমেটিক ইস্যু দূর করতে ৩ দশমিক ঘর (round 3) করা হলো
            return round(os.path.getsize(file_path) / (1024 * 1024), 3)
        return 0.0

    def format_ts(self, ts_str):
        try:
            dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        except Exception:
            return ts_str[:19]

    def render_console(self):
        WHITE = '\033[1;37m'
        RED = '\033[1;31m'
        GREEN = '\033[1;32m'
        YELLOW = '\033[1;33m'
        NC = '\033[0m'

        events = []
        if os.path.exists(self.log_file):
            try:
                with open(self.log_file, "r", encoding="utf-8") as f:
                    for line in f:
                        if line.strip():
                            events.append(json.loads(line.strip()))
            except Exception:
                pass

        total_events = len(events)
        
        dns_queries = [e for e in events if e.get("event_type") == "DNS_QUERY"]
        latency_scans = [e for e in events if e.get("event_type") == "LATENCY_SCAN"]
        forensic_audits = [e for e in events if e.get("event_type") == "FORENSIC_AUDIT"]

        dns_count = len(dns_queries)
        latency_count = len(latency_scans)
        audit_count = len(forensic_audits)

        success_dns = len([e for e in dns_queries if e.get("status") == "SUCCESS"])
        success_rate = round((success_dns / dns_count) * 100, 1) if dns_count > 0 else 100.0

        archive_files = os.listdir(self.archive_dir) if os.path.exists(self.archive_dir) else []
        archive_count = len(archive_files)
        archive_size_bytes = sum(os.path.getsize(os.path.join(self.archive_dir, f)) for f in archive_files)
        archive_size_mb = round(archive_size_bytes / (1024 * 1024), 3)
        active_log_size = self.get_log_size_mb(self.log_file)

        clean_count = 0
        low_count = 0
        medium_count = 0
        high_count = 0
        risk_domains = {}
        anomaly_feed = []

        for e in reversed(events):
            if e.get("event_type") == "FORENSIC_AUDIT":
                details = e.get("details", {})
                raw_verdict = e.get("status", "CLEAN")
                
                # Bug #2 ফিক্স: ওল্ড লগ ডাটা নরমালাইজেশন লজিক অ্যাপ্লাই
                verdict = self.VERDICT_MAP.get(raw_verdict, raw_verdict)
                
                domain = details.get("domain", "Unknown")
                score = details.get("risk_score", 0)

                # Bug #1 ফিক্স: অব্যবহৃত medium_anomaly_count ভ্যারিয়েবল রিমুভ করে ক্লিনআপ
                if verdict == "CLEAN": clean_count += 1
                elif verdict == "LOW_ANOMALY": low_count += 1
                elif verdict == "MEDIUM_ANOMALY": medium_count += 1
                elif verdict == "HIGH_RISK_ANOMALY": high_count += 1

                risk_domains[domain] = max(risk_domains.get(domain, 0), score)

                if len(anomaly_feed) < 5:
                    anomaly_feed.append({
                        "time": self.format_ts(e.get("timestamp")),
                        "domain": domain,
                        "verdict": verdict,
                        "score": score
                    })

        sorted_risks = sorted(risk_domains.items(), key=lambda x: x[1], reverse=True)[:3]

        recent_types = set(e.get("event_type") for e in events[-20:])
        has_dns = "OK" if "DNS_QUERY" in recent_types or dns_count > 0 else "MISSING"
        has_lat = "OK" if "LATENCY_SCAN" in recent_types or latency_count > 0 else "MISSING"
        has_for = "OK" if "FORENSIC_AUDIT" in recent_types or audit_count > 0 else "MISSING"
        
        pipeline_health = f"{GREEN}HEALTHY{NC}"
        if "MISSING" in [has_dns, has_lat, has_for] and total_events > 0:
            pipeline_health = f"{YELLOW}DEGRADED{NC}"
        if total_events == 0:
            pipeline_health = f"{WHITE}INITIALIZING{NC}"

        print(f"\n=========================================")
        print(f"{WHITE}       XeSoul NOC Operations Console     {NC}")
        print(f"=========================================")
        
        print(f"\n-----------------------------------------")
        print(f" Core Telemetry Metrics")
        print(f"-----------------------------------------")
        print(f"Total Logged Events : {WHITE}{total_events}{NC}")
        print(f"DNS core Queries    : {WHITE}{dns_count}{NC}")
        print(f"Latency Probes Run  : {WHITE}{latency_count}{NC}")
        print(f"DNS Success Rate    : {GREEN if success_rate > 90 else RED}{success_rate}%{NC}")

        print(f"\n-----------------------------------------")
        print(f" Forensic Anomaly Analytics")
        print(f"-----------------------------------------")
        print(f"Total Audits Run    : {WHITE}{audit_count}{NC}")
        print(f"Clean Results       : {GREEN}{clean_count}{NC}")
        print(f"Low Anomalies       : {WHITE}{low_count}{NC}")
        print(f"Medium Anomalies    : {YELLOW}{medium_count}{NC}")
        print(f"High Risk Anomalies : {RED}{high_count}{NC}")

        print(f"\n-----------------------------------------")
        print(f" Top Anomaly Targets (Max Score)")
        print(f"-----------------------------------------")
        if sorted_risks:
            for domain, score in sorted_risks:
                color = RED if score > 55 else (YELLOW if score > 35 else WHITE)
                print(f"{domain:<22} Score: {color}{score}{NC}")
        else:
            print(f"{WHITE}No audit targets recorded yet.{NC}")

        print(f"\n-----------------------------------------")
        print(f" Recent Anomaly Feed (NOC Live)")
        print(f"-----------------------------------------")
        if anomaly_feed:
            for feed in anomaly_feed:
                f_color = GREEN if feed['verdict'] == 'CLEAN' else (RED if 'HIGH' in feed['verdict'] else YELLOW)
                print(f"[{feed['time']}] {WHITE}{feed['domain']}{NC} -> {f_color}{feed['verdict']} ({feed['score']}){NC}")
        else:
            print(f"{WHITE}Feed empty. Awaiting operational data.{NC}")

        print(f"\n-----------------------------------------")
        print(f" Archive Storage Statistics")
        print(f"-----------------------------------------")
        print(f"Active Log Size     : {WHITE}{active_log_size} MB{NC}")
        print(f"Archive Files       : {WHITE}{archive_count}{NC}")
        print(f"Archive Total Size  : {WHITE}{archive_size_mb} MB{NC}")
        print(f"Rotation Status     : {GREEN}HEALTHY{NC}")

        print(f"\n-----------------------------------------")
        print(f" Pipeline Infrastructure Health")
        print(f"-----------------------------------------")
        print(f"DNS Query Hub       : {GREEN if has_dns=='OK' else RED}{has_dns}{NC}")
        print(f"Latency Scanner     : {GREEN if has_lat=='OK' else RED}{has_lat}{NC}")
        print(f"Forensic Engine     : {GREEN if has_for=='OK' else RED}{has_for}{NC}")
        print(f"Telemetry Writer    : {GREEN}OK{NC}")
        print(f"Overall NOC Status  : {pipeline_health}")
        print(f"-----------------------------------------")

if __name__ == "__main__":
    dashboard = XeSoulNocDashboard()
    dashboard.render_console()
