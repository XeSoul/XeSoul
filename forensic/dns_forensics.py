import socket
import time
import sys
import os
import requests
from datetime import datetime, UTC

# ইমপোর্ট পাথ সেটআপ (কালেক্টর মডিউল লোড করার জন্য)
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
try:
    from telemetry.collector import TelemetryCollector
except ImportError:
    sys.path.append(os.path.join(os.path.dirname(__file__), '..'))
    from telemetry.collector import TelemetryCollector

class XeSoulForensicEngine:
    def __init__(self):
        self.collector = TelemetryCollector()
        self.cf_url = "https://cloudflare-dns.com/dns-query"
        self.g_url = "https://dns.google/resolve"

    def check_xray_port(self, host="127.0.0.1", port=10808):
        """ইউজারের দেওয়া ১০৮০৮ পোর্টে কাস্টম টানেল/ভিপিএন সচল আছে কি না তা চেক করা"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1.5)
            result = sock.connect_ex((host, port))
            sock.close()
            return result == 0  # ০ মানে পোর্ট ওপেন/লাইভ আছে
        except Exception:
            return False

    def fetch_doh_raw(self, url, domain):
        """ফরেনসিক অডিটের জন্য র ডিএনএস জেসন ডাটা ও আরটিটি কালেক্ট করা"""
        params = {"name": domain, "type": "A"}
        headers = {"Accept": "application/dns-json"}
        try:
            start = time.time()
            res = requests.get(url, params=params, headers=headers, timeout=3)
            rtt = (time.time() - start) * 1000
            if res.status_code == 200:
                return res.json(), rtt
        except Exception:
            pass
        return None, None

    def calculate_overlap_ratio(self, old_ips, current_ips):
        """চ্যাটজিপিটির ডিজাইন করা গ্লোবাল সেট ইন্টারসেকশন ম্যাট্রিক্স"""
        old_set = set(old_ips)
        current_set = set(current_ips)

        if not old_set and not current_set:
            return 1.0

        union = old_set.union(current_set)
        if not union:
            return 1.0

        intersection = old_set.intersection(current_set)
        return round(len(intersection) / len(union), 2)

    def analyze_domain(self, domain):
        WHITE = '\033[1;37m'
        RED = '\033[1;31m'
        NC = '\033[0m'

        # ইউজারের URL ক্লিন করা
        if "://" in domain:
            domain = domain.split("://")[1].split("/")[0]
        if ":" in domain:
            domain = domain.split(":")[0]

        print(f"\n[*] Auditing Evidence Matrix for Target: {WHITE}{domain}{NC}")

        # ১. ক্লাউডফ্লেয়ার ও গুগল থেকে স্বাধীনভাবে ডাটা ফেচ করা
        cf_data, cf_rtt = self.fetch_doh_raw(self.cf_url, domain)
        g_data, g_rtt = self.fetch_doh_raw(self.g_url, domain)

        if not cf_data or not g_data:
            print(f"{RED}[-] Forensic Audit Failed: Multi-Resolver connection dropped.{NC}")
            return None

        # ডাটা পার্সিং ও আইপি এক্সট্রাকশন
        cf_ips = [ans["data"] for ans in cf_data.get("Answer", []) if ans.get("type") == 1]
        g_ips = [ans["data"] for ans in g_data.get("Answer", []) if ans.get("type") == 1]
        
        # টিটিএল (TTL) এক্সট্রাকশন
        cf_ttls = [ans["TTL"] for ans in cf_data.get("Answer", []) if ans.get("type") == 1]
        avg_ttl = sum(cf_ttls) / len(cf_ttls) if cf_ttls else 120

        # চ্যাটজিপিটির সাজেস্টেড v1.1 রি-ক্যালিব্রেটেড রিস্ক ওয়েট মডেল
        risk_score = 0
        
        # Layer 1: Provider Consistency Check (Weight: 15)
        provider_consistency = "CONSISTENT"
        if set(cf_ips) != set(g_ips):
            provider_consistency = "DNS_VARIANCE_DETECTED"
            risk_score += 15

        # Layer 2: TTL Anomaly Detection (Weight: 25)
        ttl_status = "NORMAL"
        if avg_ttl < 30 or avg_ttl > 86400:
            ttl_status = "TTL_ANOMALY"
            risk_score += 25

        # Layer 3: RTT Outlier Detection (Weight: 20)
        rtt_status = "NORMAL"
        avg_rtt = (cf_rtt + g_rtt) / 2
        if avg_rtt > 600:
            rtt_status = "RTT_OUTLIER"
            risk_score += 20

        # Layer 4 & 5: True Historical IP Drift Engine (চ্যাটজিপিটির অ্যালগরিদম)
        historical_ips = []
        past_logs = self.collector.read_metrics(limit=100)
        
        for log in past_logs:
            if log.get("event_type") != "DNS_QUERY":
                continue
            details = log.get("details", {})
            if details.get("domain") == domain:
                historical_ips = details.get("ips", [])
                if historical_ips:
                    break

        # ওভারল্যাপ রেশিও ক্যালকুলেট করে ড্রিফট স্ট্যাটাস নির্ধারণ করা
        if historical_ips:
            overlap_ratio = self.calculate_overlap_ratio(historical_ips, cf_ips)
            if overlap_ratio >= 0.80:
                historical_drift = "NO_DRIFT"
            elif overlap_ratio >= 0.30:
                historical_drift = "PARTIAL_DRIFT"
                risk_score += 10  # সিডিএন রোটেশন ফ্রেন্ডলি ওয়েট
            else:
                historical_drift = "FULL_DRIFT"
                risk_score += 15  # ফলস পজিটিভ এড়াতে ৩০ থেকে কমিয়ে ১৫ করা হলো
        else:
            overlap_ratio = 1.0  # কোনো পুরোনো লগ না থাকলে ফ্রেশ ১.০ ধরা হবে
            historical_drift = "NO_DRIFT"

        # ফরেনসিকভাবে নিরাপদ অ্যানোমালি-বেসড ভার্ডিক্ট মডেল
        if risk_score <= 15:
            verdict = "CLEAN"
        elif risk_score <= 35:
            verdict = "LOW_ANOMALY"
        elif risk_score <= 55:
            verdict = "MEDIUM_ANOMALY"
        else:
            verdict = "HIGH_RISK_ANOMALY"  # সরাসরি স্পুফিং না বলে অ্যানোমালি ফ্ল্যাগ করা

        # চ্যাটজিপিটির সাজেস্টেড আপগ্রেডেড রিপোর্ট স্কিমা
        report = {
            "domain": domain,
            "provider_consistency": provider_consistency,
            "ttl_status": ttl_status,
            "historical_drift": historical_drift,
            "overlap_ratio": overlap_ratio,
            "historical_ips": historical_ips,
            "current_ips": cf_ips,
            "rtt_status": rtt_status,
            "risk_score": risk_score,
            "verdict": verdict
        }

        # জেনারেট হওয়া ফরেনসিক রিপোর্ট ডাটা পাইপলাইনে পুশ করা
        self.collector.log_event("FORENSIC_AUDIT", verdict, report)

        # স্ক্রিনে সুন্দর ছক রেন্ডার করা
        print(f"\n-----------------------------------------")
        print(f"       XeSoul Forensic Audit Report      ")
        print(f"-----------------------------------------")
        print(f"Provider Agreement : {WHITE}{provider_consistency}{NC}")
        print(f"TTL Integrity      : {WHITE}{ttl_status} (Avg: {int(avg_ttl)}s){NC}")
        print(f"Historical Drift   : {WHITE}{historical_drift} (Ratio: {overlap_ratio}){NC}")
        print(f"RTT Status         : {WHITE}{rtt_status} ({int(avg_rtt)} ms){NC}")
        print(f"Risk Score Matrix  : {RED if risk_score > 40 else WHITE}{risk_score}{NC}")
        print(f"Final Verdict      : {RED if verdict in ['MEDIUM_ANOMALY', 'HIGH_RISK_ANOMALY'] else WHITE}[ {verdict} ]{NC}")
        print(f"-----------------------------------------")
        return report

def main():
    WHITE = '\033[1;37m'
    RED = '\033[1;31m'
    NC = '\033[0m'

    print(f"{WHITE}====== XeSoul Network Forensic Engine ======{NC}")
    engine = XeSoulForensicEngine()

    # সুবীরের কাস্টম ১০৮০৮ পোর্ট লুপ ও ভিপিএন অ্যাক্টিভেশন অ্যালার্ট লজিক
    while True:
        if engine.check_xray_port():
            print(f"[+] VPN/Xray tunnel successfully detected on port 10808!")
            break
        else:
            print(f"{RED}[!] The VPN is not currently running on port 10808; turn on the VPN for port 10808 and press Enter.{NC}")
            input()  # ইউজার অন করে এন্টার চাপার জন্য ওয়েট করবে

    # পোর্ট অন হলে ইউজারের কাছ থেকে টার্গেট চাওয়া
    target = input(f"\nEnter Forensic Target Web Link/Domain: {WHITE}").strip()
    if target:
        engine.analyze_domain(target)
    else:
        print(f"{RED}[-] Error: Target cannot be empty!{NC}")

if __name__ == "__main__":
    main()
