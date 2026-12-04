<<<<<<< HEAD
# Smart LAN Security Monitor

Smart LAN Security Monitor is an educational, defensive Python and Flask application for monitoring authorized local networks. It discovers LAN devices, flags suspicious ARP activity associated with spoofing, records DNS query metadata, imports Wireshark DNS CSV logs, and presents alerts, devices, and domain history in a dashboard. Common-port checks are limited to discovered private IPv4 devices.

## Features

- Discover devices from the local ARP cache and monitor ARP traffic.
- Detect gateway MAC changes, duplicate IP/MAC mappings, repeated MAC use, and high ARP volume.
- Passively record DNS query metadata and import Wireshark DNS CSV logs.
- View device domain history, filters, and CSV exports.
- Review live device, alert, DNS, and severity data on the dashboard.
- Run common-port checks only against discovered private IPv4 devices.
- Use the DNS logging server on a network you are authorized to monitor.

## Important safety note
Use this only on your own laptop, college lab, or network where you have permission. This project is for defensive monitoring and education.

## Required tools
- Python 3.x
- Wireshark
- Npcap on Windows
- VS Code or any code editor

## Setup on Windows
Open Command Prompt or PowerShell inside this folder.

```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Then open:

```text
http://127.0.0.1:8000
```

Run the automated regression checks with:

```bash
py -m unittest discover -s tests -v
```

## First demo without admin permission

1. Run the app.
2. Click **Load Demo Data**.
3. Open Dashboard, Devices, Alerts, and Awareness pages.
4. Explain how each alert relates to sniffing detection.

## Real local monitoring demo

1. Install Wireshark and Npcap.
2. Run Command Prompt as Administrator.
3. Activate the virtual environment.
4. Run `python app.py`.
5. Open Settings and save your gateway IP and MAC.
6. Click **Scan ARP Cache** to discover local devices.
7. Click **Start Live Monitor** and use **Stop Live Monitor** when finished.
8. Use the scanner only for a discovered device on a network you are authorized to test.

## Useful Wireshark filters

```text
arp
dns
http
tcp
ip.addr == 192.168.1.5
```

## Project modules

- Dashboard
- Device discovery
- Alert history
- Gateway spoofing detection
- ARP traffic monitoring
- Awareness page
- Demo data generator

## Viva explanation

This system monitors ARP traffic and device mappings in a LAN. Sniffing attacks often use ARP spoofing to redirect traffic through an attacker machine. The project detects possible sniffing-related behavior by comparing the trusted gateway MAC address with observed ARP packets and identifying suspicious IP/MAC changes.

=======
# smart_LAN_security_monitor
A defensive Python/Flask LAN monitor for device discovery, ARP spoofing indicators, DNS metadata logging, and Wireshark log imports with an interactive dashboard for alerts and device history. Built for education and authorized networks.
>>>>>>> origin/main
