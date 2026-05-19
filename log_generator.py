import random
from datetime import datetime, timedelta


ENDPOINTS = ["/home", "/login", "/dashboard"]
METHODS = ["GET", "POST"]
STATUS_CODES = [200, 400, 404, 401, 500, 502, 503]
CHANCES = [60, 5, 5, 15, 5, 5, 5]

def generate_timestamp(base_time, offset_seconds):
    new_time = base_time + timedelta(seconds=offset_seconds)
    formatted_time = new_time.strftime("[%d/%b/%Y %H:%M:%S]")
    return formatted_time

def generate_log_line(ip, timestamp, method, endpoint, status, size):
    return f'{ip} - - {timestamp} "{method} {endpoint} HTTP/1.1" {status} {size}'

def generate_log_file(filename, num_lines, chances):
    SUSPICIOUS_IP = "185.220.101.45"
    start_time = datetime.now()
    total_offset = 0

    with open(filename, "w") as file:
        
        for _ in range(num_lines):
            time_jump = random.randint(0, 7)
            total_offset += time_jump
            timestamp = generate_timestamp(start_time, total_offset)

            if random.random() <= 0.05: 
                ip = SUSPICIOUS_IP
                status = random.choices([401, 200], weights=[85, 15], k=1)[0]
            else:
                ip = f"{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}"
                status = random.choices(STATUS_CODES, weights=chances, k=1)[0]
            method = random.choice(METHODS)
            endpoint = random.choice(ENDPOINTS)
            size = random.randint(16, 1024)
            log_line = generate_log_line(ip, timestamp, method, endpoint, status, size)
            
            file.write(log_line + "\n")

if __name__ == "__main__":
   
    try:
       
        number = int(input("Choose A Length: "))
        
        generate_log_file("access.log", number, CHANCES)
        print(f"Congrats! {number} line of log data has created!")
        
    except ValueError:
        print("Error: Enter A Valid Number!")