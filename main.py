from collections import Counter

def read_logs(filename):
    """Read security log records from a file"""
    with open(filename, "r") as file:
        logs=file.readlines()

    return logs

def parse_log_line(line):
    """Separate a log line into its individual fields"""
    parts=line.split()

    event={
        "time":parts[0],
        "username":parts[1],
        "ip":parts[2],
        "status":parts[3]
    }

    return event


def load_events(filename):
    """Read log records and convert them into dictionaries"""
    logs=read_logs(filename)
    events=[]

    for line in logs:
        event=parse_log_line(line)
        events.append(event)

    return events

events= load_events("sample_logs.txt")

for event in events:
    print(event)

def count_failed_attempts(events):
    failed_count=0
    for event in events:
        if event["status"] == "FAILED":
            failed_count+=1

    return failed_count

events=load_events("sample_logs.txt")
failed=count_failed_attempts(events)
print(f"Failed login attempts: {failed}")

def count_successful_attempts(events):
    successful_count=0
    for event in events:
        if event["status"] == "SUCCESS":
            successful_count+=1

    return successful_count

events=load_events("sample_logs.txt")
successful=count_successful_attempts(events)
print(f"Successful login attempts: {successful}")

events=load_events("sample_logs.txt")
failed=count_failed_attempts(events)
successful=count_successful_attempts(events)
print()
print("==== LOGIN ANALYSIS ====")
print(f"Successful attempts: {successful}")
print(f"Failed attempts: {failed}")
print(f"Total attempts: {successful + failed}")

def detect_suspicious_ips(events, threshold=3):
    failed_ips=[]
    for event in events:
        if event["status"]=="FAILED":
            failed_ips.append(event["ip"])
    ip_counts=Counter(failed_ips)
    suspicious_ips={}
    for ip,count in ip_counts.items():
        if count>=threshold:
            suspicious_ips[ip]=count
    return suspicious_ips

events=load_events("sample_logs.txt")
suspicious=detect_suspicious_ips(events)
print("Suspicious IP addresses:", suspicious)

def generate_report(events, suspicious_ips):
    successful=count_successful_attempts(events)
    failed=count_failed_attempts(events)

    report="===== MINI SOC SECURITY REPORT =====\n"
    report+=f"total login attempts: {successful + failed}\n"
    report+=f"Sucessful attempts: {successful}\n"
    report+=f"failed attempts: {failed}\n"

    report+="\n===== SUSPICIOUS IP ADDRESSES =====\n"

    if suspicious_ips:
        for ip, count in suspicious_ips.items():
            report += f"{ip} - {count} failed attempts\n"
    else:
        report +="No suspicious IP addresses detected.\n"

    return report            

events = load_events("sample_logs.txt")

suspicious = detect_suspicious_ips(events)

report = generate_report(events, suspicious)

print(report)

