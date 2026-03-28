# 🔌 Network Port Scanner
**Language:** Python 3 | **Author:** Zachari Higgins

TCP connect port scanner with banner grabbing, CIDR range support, concurrent threading, and JSON/CSV output.

## Features
- Single host, CIDR range, or hostname targets
- Top 100 common ports preset or custom ranges
- Concurrent scanning via ThreadPoolExecutor
- Service identification and banner grabbing
- JSON and CSV export

## Usage
```bash
python port_scanner.py --target 192.168.1.1
python port_scanner.py --target 10.0.0.0/24 --ports 22,80,443,3389
python port_scanner.py --target 10.0.0.1 --ports 1-1024 --threads 100 --output results.json
```

## Ethical Use
Only scan networks you own or have written authorization to test.