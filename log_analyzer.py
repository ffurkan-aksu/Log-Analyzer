import re

GREEN = '\033[92m'
CYAN = '\033[96m'
RED = '\033[91m'
YELLOW = '\033[93m'
RESET = '\033[0m'

def file_reader():
 try:
    with open("access.log", "r") as file:
        return file.readlines()
 except FileNotFoundError:
     print(f"{RED}Log File Could Not Be Found!{RESET}")
     return None
    
    
def log_analyzer(file):

    ip_addresses_set = set()
    all_ip_addresses = {
    }
    suspicious = []
    brute_attack = []
    total_requests = 0

    total_401 = 0
    total_404 = 0
    total_500 = 0
    total_200 = 0
    total_400 = 0
    total_502 = 0
    total_503 = 0
    for line in file:
        matches = re.search(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})", line)
        c_match = re.search(r'HTTP/1\.1" (\d{3})', line)
        

        if matches and c_match:
            ip = matches.group()
            ip_addresses_set.add(ip)
            total_requests += 1
            code_ = c_match.group(1)

            
            if ip not in all_ip_addresses:
                all_ip_addresses[ip] = {
                    "count": 0,
                    "codes": {}
                }
                all_ip_addresses[ip]["count"] += 1
                if code_ not in all_ip_addresses[ip]["codes"]:
                    all_ip_addresses[ip]["codes"][code_] = 0

                all_ip_addresses[ip]["codes"][code_] += 1
            else:
                 all_ip_addresses[ip]["count"] += 1
                 if code_ not in all_ip_addresses[ip]["codes"]:
                    all_ip_addresses[ip]["codes"][code_] = 0
                 all_ip_addresses[ip]["codes"][code_] += 1

            if code_ == "401":
                total_401 += 1
            elif code_ == "404":
                total_404 += 1
            elif code_ == "500":
                total_500 += 1
            elif code_ == "200":
                total_200 += 1
            elif code_ == "400":
                total_400 += 1
            elif code_ == "502":
                total_502 += 1
            elif code_ == "503":
                total_503 += 1

    print("Analyzing...")

        

    for ip in all_ip_addresses:
        if all_ip_addresses[ip]["count"] >= 2 and ("401" in all_ip_addresses[ip]["codes"] and all_ip_addresses[ip]["codes"]["401"] >= 2):
            brute_attack.append(ip)
        elif all_ip_addresses[ip]["count"] >= 1 and ("401" in all_ip_addresses[ip]["codes"] and all_ip_addresses[ip]["codes"]["401"] >= 1):
            suspicious.append(ip)

  
    total_ip_addresses = len(ip_addresses_set)
    clear_brute = " - ".join(brute_attack)
    top5 = sorted(all_ip_addresses.items(), key=lambda x: x[1]["count"], reverse=True)[:5]
    


    print(f"{YELLOW}==={CYAN} LOG ANALYSIS REPORT {YELLOW}==={RESET}")
    print("")
    print(f"Total Requests: {total_requests}")
    print(f"Unique IPs: {total_ip_addresses}")
    print(f"Successful Attempts: {total_200}")
    print(f"{GREEN}\nTop 5 IPs:{RESET}")
    for ip, data in top5:
        if ip in brute_attack:
            print(f"{RED}{ip}: {data['count']} Attempts [Possible Brute Attack]{RESET}")
        elif ip in suspicious:
            print(f"{YELLOW}{ip}: {data['count']} Attempts [Possible Suspicious Activity]{RESET}")
        else:
            print(f"{ip}: {data['count']} Attempts")
    print("")
    if len(suspicious) != 0 or len(brute_attack) != 0:
        print(f"{RED}==== [!] SUSPICIOUS ACTIVITY DETECTED ====={RESET}")

        print(f"Total Possible Brute Attack IPs: {len(brute_attack)}")
        print(f"Total Suspicious IPs: {len(suspicious)}")
        if len(brute_attack) != 0:
            print(f"Possible Brute Attacker IP(s): {clear_brute}")
        print("")
        print(f"{YELLOW}Error Summary:{RESET}")
        print(f" [400] Bad Request: {total_400}")
        print(f" [401] Unauthorized: {total_401}")
        print(f" [404] Not Found: {total_404}")
        print(f" [500] Server Error: {total_500}")
        print(f" [502] Bad Gateway: {total_502}")
        print(f" [503] Service Unavailable Error: {total_503}")
    else:
         print("No Suspicious Activity Detected!")


def main():
    data = file_reader()
    if not data:
        return
    log_analyzer(data)
if __name__ == "__main__":
    main()
