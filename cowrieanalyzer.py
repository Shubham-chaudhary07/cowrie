import json
from collections import defaultdict

log_file = "cowrie.json"
ips = defaultdict(set)
commands = defaultdict(set)

with open(log_file,"r") as f:
    for line in f:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        ip = event.get("src_ip")
        if event.get("eventid") in ["cowrie.login.failed", "cowrie.login.success"]:
            username = event.get("username")
            password = event.get("password")
            port = event.get("protocol")
            ips[ip].add(f"{username}:{password}:{port}")

        if event.get("eventid") in ["cowrie.command.input"]:
            cmd = event.get("input")
            commands[ip].add(f"{cmd}")


for ip in ips:
    print("="*50)
    print(f"IP:{ip}")
    for cred in ips[ip]:
        print(f"  - {cred}")

    print("Commands:")
    for cmd in commands[ip]:
        print(f"  - {cmd}")
