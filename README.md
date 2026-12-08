\# CodeAlpha - Basic Network Sniffer



A Python-based network packet sniffer built with `scapy` to capture and inspect live network traffic (IPv4/IPv6, TCP, UDP, ICMP, ports, and payload previews).



\## Features

\- Captures live packets from the active network interface

\- Extracts source/destination IP addresses, protocol types, and ports

\- Displays printable payload previews and byte lengths

\- Supports packet count (`-c`) and BPF filter (`-f`) arguments



\## Usage

Run the script from an Administrator terminal:



```bash

python sniffer.py -c 15

