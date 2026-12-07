import argparse
import struct
from scapy.all import Ether, Raw, get_if_hwaddr, sendp

ETHERTYPE = 0x88B5
VERSION = 1
MSG_UNICAST = 0x01
MSG_BROADCAST = 0x02
BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"


def build_frame(src_mac: str, dst_mac: str, name: str, text: str, msg_type: int):
    body = f"{name}\x00{text}".encode("utf-8")
    header = struct.pack("!BBH", VERSION, msg_type, len(body))
    return Ether(src=src_mac, dst=dst_mac, type=ETHERTYPE) / Raw(load=header + body)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--iface", required=True)
    p.add_argument("--dst", required=True)
    p.add_argument("--name", required=True)
    args = p.parse_args()

    src_mac = get_if_hwaddr(args.iface)
    print(f"[{args.name}] {args.iface} ({src_mac}) -> {args.dst}")
    print("Type a message. Prefix with /b for broadcast. Type /q to quit.")

    while True:
        line = input("> ").strip()
        if not line:
            continue
        if line == "/q":
            break
        if line.startswith("/b "):
            dst, msg_type, text = BROADCAST_MAC, MSG_BROADCAST, line[3:].strip()
        else:
            dst, msg_type, text = args.dst, MSG_UNICAST, line
        if not text:
            continue
        sendp(build_frame(src_mac, dst, args.name, text, msg_type), iface=args.iface, verbose=False)


if __name__ == "__main__":
    main()