import argparse
from datetime import datetime
from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, Raw


def format_payload(payload_bytes: bytes, max_len: int = 80) -> str:
    if not payload_bytes:
        return "<bos>"
    snippet = payload_bytes[:max_len]
    printable = "".join(chr(b) if 32 <= b <= 126 else "." for b in snippet)
    suffix = "..." if len(payload_bytes) > max_len else ""
    return f"{printable}{suffix} ({len(payload_bytes)} bayt)"


def process_packet(packet) -> None:
    timestamp = datetime.now().strftime("%H:%M:%S")
    src_ip = "N/A"
    dst_ip = "N/A"
    protocol = "OTHER"
    ports_info = ""

    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
    elif IPv6 in packet:
        src_ip = packet[IPv6].src
        dst_ip = packet[IPv6].dst

    if TCP in packet:
        protocol = "TCP"
        ports_info = f" | Port: {packet[TCP].sport} -> {packet[TCP].dport}"
    elif UDP in packet:
        protocol = "UDP"
        ports_info = f" | Port: {packet[UDP].sport} -> {packet[UDP].dport}"
    elif ICMP in packet:
        protocol = "ICMP"
        ports_info = f" | Type={packet[ICMP].type} Code={packet[ICMP].code}"

    payload_text = ""
    if Raw in packet:
        payload_text = f"\n       Payload: {format_payload(bytes(packet[Raw].load))}"

    if src_ip != "N/A" or protocol != "OTHER":
        print(f"[{timestamp}] [{protocol}] {src_ip} -> {dst_ip}{ports_info}{payload_text}")


def main() -> None:
    parser = argparse.ArgumentParser(description="CodeAlpha - Basic Network Sniffer")
    parser.add_argument("-f", "--filter", default="", help="BPF filter (mes: 'tcp or udp')")
    parser.add_argument("-c", "--count", type=int, default=15, help="Tutulacaq paket sayi (0 = limitsiz)")
    args = parser.parse_args()

    print("Packet Sniffer ishe dushdu. Dayandirmaq uchun CTRL+C basin...")
    try:
        sniff(
            filter=args.filter if args.filter else None,
            prn=process_packet,
            count=args.count,
            store=False,
        )
    except PermissionError:
        print("Xeta: CMD-ni Administrator kimi achib yeniden yoxlayin.")
    except KeyboardInterrupt:
        print("\nSniffer dayandirildi.")


if __name__ == "__main__":
    main()