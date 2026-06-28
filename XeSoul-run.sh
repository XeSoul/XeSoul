#!/data/data/com.termux/files/usr/bin/bash

# ১. Directory Validation (যেকোনো লোকেশন থেকে স্ক্রিপ্ট রান করার সুবিধা)
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR" || exit 1

# টার্মিনাল স্ক্রিন ক্লিয়ার করা
clear

# ANSI কালার কোড ডিফাইন করা
WHITE='\033[1;37m'
RED='\033[1;31m'
NC='\033[0m' # No Color

# বড় আকারের সাদা রঙের XeSoul ব্যানার প্রদর্শন
echo -e "${WHITE}██╗  ██╗███████╗███████╗ ██████╗ ██╗   ██╗██╗"
echo -e "╚██╗██╔╝██╔════╝██╔════╝██╔═══██╗██║   ██║██║"
echo -e " ╚███╔╝ █████╗  ███████╗██║   ██║██║   ██║██║"
echo -e " ██╔██╗ ██╔══╝  ╚════██║██║   ██║██║   ██║██║"
echo -e "██╔╝ ██╗███████╗███████║╚██████╔╝╚██████╔╝███████╗"
echo -e "╚═╝  ╚═╝╚══════╝╚══════╝ ╚═════╝  ╚═════╝ ╚══════╝${NC}"

# প্রফেশনাল বিল্ড ও স্ট্যাটাস হেডার
echo -e "${RED}♥️  XeSoul Network Operations Center (NOC)${NC}"
echo -e "${RED}   Build: v1.0.0-alpha | Status: Development ♥️${NC}"
echo ""

# ২. Python File Existence Check Helper Function
run_module() {
    if [ -f "$1" ]; then
        python3 "$1"
    else
        echo -e "${RED}[ERROR] Missing Core Module: $1${NC}"
        echo -e "${WHITE}[INFO] Work in progress. Building this engine next!${NC}"
    fi
}

# ৩. মেনু লুপ
while true
do
    echo -e "${WHITE}=========================================${NC}"
    echo -e "1) ${WHITE}Smart DNS Core Resolver${NC}     [v1.0 Core]"
    echo -e "2) ${WHITE}Network Forensic Engine${NC}     [v1.0 Core]"
    echo -e "3) ${WHITE}Telemetry & Live Dashboard${NC}  [v1.0 Core]"
    echo -e "4) ${WHITE}Global Latency Scanner${NC}      [v1.0 Core]"
    echo -e "5) ${RED}Geo Drift Analysis${NC}          [v1.1 Roadmap]"
    echo -e "6) ${RED}Subnet Reputation Engine${NC}    [v1.1 Roadmap]"
    echo -e "7) ${RED}DNS Provider Benchmark${NC}      [v1.1 Roadmap]"
    echo -e "8) ${RED}System Status & NOC Logs${NC}    [v1.1 Roadmap]"
    echo -e "9) ${RED}Exit System${NC}"
    echo -e "${WHITE}=========================================${NC}"
    echo ""

    read -p "Select Option: " choice

    case $choice in
        1)
            run_module "main.py"
            echo ""
            read -p "Press Enter to return to XeSoul menu..." confirm
            clear
            ;;
        2)
            run_module "forensic/dns_forensics.py"
            echo ""
            read -p "Press Enter to return to XeSoul menu..." confirm
            clear
            ;;
        3)
            run_module "telemetry/dashboard.py"
            echo ""
            read -p "Press Enter to return to XeSoul menu..." confirm
            clear
            ;;
        4)
            run_module "scanner/latency.py"
            echo ""
            read -p "Press Enter to return to XeSoul menu..." confirm
            clear
            ;;
        5) echo -e "${RED}[!] Geo Drift Analysis is a part of v1.1 Roadmap.${NC}" ;;
        6) echo -e "${RED}[!] Subnet Reputation Engine is a part of v1.1 Roadmap.${NC}" ;;
        7) echo -e "${RED}[!] DNS Provider Benchmark is a part of v1.1 Roadmap.${NC}" ;;
        8) echo -e "${RED}[!] System Status Monitor is a part of v1.1 Roadmap.${NC}" ;;
        9)
            echo -e "${RED}Shutting down XeSoul NOC. System Secured. Goodbye!${NC}"
            exit 0
            ;;
        *)
            echo -e "${RED}Invalid Option! Please select between 1-9.${NC}"
            echo ""
            read -p "Press Enter to return to XeSoul menu..." confirm
            clear
            ;;
    esac
    echo ""
done
