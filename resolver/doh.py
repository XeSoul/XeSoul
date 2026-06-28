import requests
import json
import time
from datetime import datetime, UTC

class DoHResolver:
    def __init__(self):
        self.providers = [
            {"name": "cloudflare", "url": "https://cloudflare-dns.com/dns-query"},
            {"name": "google", "url": "https://dns.google/resolve"}
        ]

    def resolve_domain(self, domain, record_type="A"):
        """
        DoH এন্ডপয়েন্ট ব্যবহার করে অটোমেটিক ফালব্যাক, টাইমস্ট্যাম্প এবং DNS স্ট্যাটাস ডিটেকশন।
        """
        # ইউজার যদি পুরো URL (https://...) ইনপুট দেয়, তবে ডোমেইন অংশটুকু আলাদা করা
        if "://" in domain:
            domain = domain.split("://")[1].split("/")[0]
        if ":" in domain:
            domain = domain.split(":")[0]

        fallback_used = False
        errors = {}

        for index, provider in enumerate(self.providers):
            p_name = provider["name"]
            p_url = provider["url"]
            
            if index > 0:
                fallback_used = True

            params = {"name": domain, "type": record_type}
            headers = {"Accept": "application/dns-json"}
            
            rtt_list = []
            success_count = 0
            ips = []
            response_code = 0
            
            try:
                for _ in range(3):
                    start_time = time.time()
                    response = requests.get(p_url, params=params, headers=headers, timeout=3)
                    rtt = (time.time() - start_time) * 1000
                    
                    if response.status_code == 200:
                        rtt_list.append(rtt)
                        if not ips:
                            data = response.json()
                            response_code = data.get("Status", 0)
                            if "Answer" in data:
                                for answer in data["Answer"]:
                                    if answer["type"] == 1:
                                        ips.append(answer["data"])
                        success_count += 1
                
                if success_count > 0:
                    avg_rtt = sum(rtt_list) / len(rtt_list)
                    
                    # চ্যাটজিপিটির সাজেস্টেড ডিএনএস এরর হ্যান্ডলিং (যেমন NXDOMAIN)
                    if response_code != 0:
                        return {
                            "status": "DNS_ERROR",
                            "domain": domain,
                            "avg_rtt_ms": round(avg_rtt, 2),
                            "provider": p_name,
                            "fallback_used": fallback_used,
                            "response_code": response_code,
                            "timestamp": datetime.now(UTC).isoformat()
                        }
                        
                    return {
                        "status": "SUCCESS",
                        "domain": domain,
                        "ips": ips,
                        "avg_rtt_ms": round(avg_rtt, 2),
                        "provider": p_name,
                        "fallback_used": fallback_used,
                        "response_code": response_code,
                        "timestamp": datetime.now(UTC).isoformat()
                    }
                    
            except requests.exceptions.RequestException as e:
                errors[p_name] = str(e)
                continue

        return {
            "status": "TOTAL_CONNECTION_FAILED",
            "domain": domain,
            "errors": errors,
            "timestamp": datetime.now(UTC).isoformat()
        }

if __name__ == "__main__":
    print("[*] Testing XeSoul Resilient DoH Engine v1.0.2...")
    resolver = DoHResolver()
    print(json.dumps(resolver.resolve_domain("example.com"), indent=4))
