# Project Report: Smart LAN Security Monitor 

## Introduction
This project integrates Network Scanning Concepts and Network Sniffing into a unified defensive monitoring tool. It helps detect misuse of sniffing techniques, particularly ARP spoofing in LAN environments.
Network sniffing is the process of capturing network packets. It is useful for network troubleshooting, but attackers can misuse sniffing to observe sensitive traffic. In switched networks, attackers often use ARP spoofing to redirect traffic through their device. This project focuses on detecting suspicious ARP behavior related to sniffing attacks.

## Objectives
- Understand sniffing concepts and Wireshark packet analysis.
- Identify suspicious ARP activity in a local network.
- Detect gateway MAC address changes.
- Provide a dashboard for alerts, devices, and prevention tips.
- Implemented host/port scanning techniques
- Built packet sniffing and DNS analysis capabilities
- Integrated Wireshark workflows
- Developed detection for common ARP spoofing indicators

## Tools and Technologies
- Python + Flask + Scapy + dnslib
- SQLite
- Wireshark (import + concepts)
- Npcap (Windows)

## Architecture
1. Scanning Module: ARP discovery + port scanning
2. Sniffing Module: DNS/ARP packet capture + analysis
3. Detection Engine: Rules for spoofing and anomalies
4. Web Dashboard: Visualization and reporting

## Detection Techniques
1. Gateway MAC Change Detection
2. Duplicate IP-to-MAC Mapping Detection
3. Same MAC Used by Multiple IP Addresses
4. High ARP Traffic Detection

## Expected Outcome
The system helps users understand network sniffing and provides a defensive tool to monitor possible ARP spoofing or sniffing-related activity in a LAN.

## Enhancements
- Added a dashboard with real seven-day DNS and alert severity statistics.
- Added controls to start and stop passive ARP monitoring.
- Limited common-port checks to discovered private IPv4 devices.
- Added regression tests for monitoring, history, dashboard, and scanner flows.

## Limitation
The system is designed for educational tool and defensive use. Requires admin privileges for live capture. It should only be used in authorized networks.
The monitor records ARP and DNS metadata; it does not collect credentials or full browsing content.
