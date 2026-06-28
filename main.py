import json
import sys
import os
try:
    from resolver.doh import DoHResolver
    from telemetry.collector import TelemetryCollector
except ImportError:
    sys.path.append(os.path.dirname(os.path.abspath(__file__)))
    from resolver.doh import DoHResolver
    from telemetry.collector import TelemetryCollector

def run_smart_resolver():
    WHITE = '\033[1;37m'
    RED = '\033[1;31m'
    NC = '\033[0m'

    print(f"{WHITE}====== XeSoul Smart DNS Core Resolver ======{NC}")
    print("Enter the target domain or web link to analyze.")
    print("-" * 44)
    
    target_input = input(f"{WHITE}Target Link/Domain: {NC}").strip()
    
    if not target_input:
        print(f"{RED}[-] Error: Target cannot be empty!{NC}")
        return

    print(f"\n[*] Launching Secure DoH Query for: {target_input}...")
    
    resolver = DoHResolver()
    collector = TelemetryCollector()
    
    result = resolver.resolve_domain(target_input)
    
    # চ্যাটজিপিটির সাজেস্টেড v1.1 স্কিমা: 'ips' ফিল্ড অ্যাড করা হয়েছে
    if result["status"] == "SUCCESS" or result["status"] == "DNS_ERROR":
        dns_metrics = {
            "domain": result["domain"],
            "provider": result["provider"],
            "ips": result.get("ips", []), # রিয়েল আইপি সেট ডাটা পাইপলাইনে পাস করা
            "response_code": result["response_code"],
            "avg_rtt_ms": result["avg_rtt_ms"]
        }
        collector.log_event("DNS_QUERY", result["status"], dns_metrics)
    else:
        collector.log_event("DNS_QUERY", "FAILED", {"domain": target_input, "reason": result["status"]})
    
    print(f"\n{WHITE}[+] Analysis Result Log:{NC}")
    print(json.dumps(result, indent=4))
    print("-" * 44)

if __name__ == "__main__":
    run_smart_resolver()
