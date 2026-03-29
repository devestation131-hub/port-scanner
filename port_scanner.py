#!/usr/bin/env python3
"""
port_scanner.py — Network Port Scanner with Banner Grabbing
Author : Zachari Higgins
TCP connect scanner with CIDR support, concurrent scanning, and JSON/CSV output.

Usage:
    python port_scanner.py --target 192.168.1.1
    python port_scanner.py --target 10.0.0.0/24 --ports 22,80,443,3389
    python port_scanner.py --target 10.0.0.1 --ports 1-1024 --threads 100 --output results.json
"""

import socket, sys, argparse, json, csv, ipaddress, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

TOP_100_PORTS = [
    7,20,21,22,23,25,43,53,67,68,69,79,80,88,110,111,113,119,123,135,137,138,139,
    143,161,162,179,194,201,264,389,443,445,500,502,512,513,514,515,520,523,554,587,
    631,636,873,902,993,995,1025,1080,1194,1433,1434,1521,1604,1723,2049,2082,2083,
    2100,2222,2375,2376,3128,3268,3306,3389,3690,4443,4444,5060,5432,5500,5631,5632,
    5800,5900,5938,5984,6000,6379,6660,6667,7001,7077,7199,8000,8008,8080,8081,8443,
    8888,9000,9090,9200,9418,9999,10000,27017,27018,28017
]

def scan_port(host, port, timeout=2, grab_banner=True):
    """Scan a single port. Returns (port, status, service, banner) or None."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        if result == 0:
            service = "unknown"
            try:
                service = socket.getservbyport(port, "tcp")
            except OSError:
                pass
            banner = ""
            if grab_banner:
                try:
                    sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                    banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()[:200]
                except Exception:
                    pass
            sock.close()
            return (port, "open", service, banner)
        sock.close()
        return None
    except Exception:
        return None

def parse_ports(port_str):
    """Parse port string: '22,80,443' or '1-1024' or 'top100'."""
    if port_str.lower() == "top100":
        return TOP_100_PORTS
    ports = []
    for part in port_str.split(","):
        if "-" in part:
            start, end = part.split("-", 1)
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))

def scan_host(host, ports, threads=50, timeout=2, grab_banner=True):
    """Scan all ports on a single host concurrently."""
    results = []
    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {
            executor.submit(scan_port, host, port, timeout, grab_banner): port
            for port in ports
        }
        for future in as_completed(futures):
            result = future.result()
            if result:
                results.append(result)
    return sorted(results, key=lambda r: r[0])

def main():
    parser = argparse.ArgumentParser(description="Network Port Scanner")
    parser.add_argument("--target", required=True, help="IP, hostname, or CIDR range")
    parser.add_argument("--ports", default="top100", help="Ports: 22,80,443 or 1-1024 or top100")
    parser.add_argument("--threads", type=int, default=50, help="Concurrent threads (default: 50)")
    parser.add_argument("--timeout", type=float, default=2, help="Socket timeout seconds")
    parser.add_argument("--no-banner", action="store_true", help="Skip banner grabbing")
    parser.add_argument("--output", help="Output file (.json or .csv)")
    args = parser.parse_args()
    
    ports = parse_ports(args.ports)
    
    # Resolve targets
    targets = []
    try:
        network = ipaddress.ip_network(args.target, strict=False)
        targets = [str(ip) for ip in network.hosts()] if network.num_addresses > 1 else [str(network.network_address)]
    except ValueError:
        targets = [args.target]
    
    print(f"\n\033[96m[*] Port Scanner — {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\033[0m")
    print(f"[*] Targets: {len(targets)} host(s) | Ports: {len(ports)} | Threads: {args.threads}")
    print(f"{'='*65}\n")
    
    all_results = {}
    start = time.time()
    
    for host in targets:
        print(f"\033[96m[*] Scanning {host}...\033[0m")
        results = scan_host(host, ports, args.threads, args.timeout, not args.no_banner)
        all_results[host] = results
        
        if results:
            print(f"{'PORT':<10} {'STATE':<8} {'SERVICE':<18} {'BANNER'}")
            print(f"{'-'*65}")
            for port, state, service, banner in results:
                banner_short = banner[:40].replace("\n", " ") if banner else ""
                print(f"\033[92m{port:<10} {state:<8} {service:<18}\033[0m {banner_short}")
            print(f"\n[+] {len(results)} open port(s) on {host}\n")
        else:
            print(f"[-] No open ports found on {host}\n")
    
    elapsed = time.time() - start
    print(f"\033[96m[*] Scan complete in {elapsed:.1f}s\033[0m")
    
    # Output
    if args.output:
        output_data = {host: [{"port": p, "state": s, "service": svc, "banner": b}
                              for p, s, svc, b in results] for host, results in all_results.items()}
        if args.output.endswith(".json"):
            with open(args.output, "w") as f:
                json.dump(output_data, f, indent=2)
        elif args.output.endswith(".csv"):
            with open(args.output, "w", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(["host", "port", "state", "service", "banner"])
                for host, results in all_results.items():
                    for p, s, svc, b in results:
                        writer.writerow([host, p, s, svc, b])
        print(f"[+] Results saved to {args.output}")

if __name__ == "__main__":
    main()
