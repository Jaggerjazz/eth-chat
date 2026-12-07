import argparse
import struct
from scapy.all import Ether, Raw, get_if_hwaddr, sniff

ETHERTYPE = 0x88B5
VERSION = 1
HEADER_FMT = "!BBH"
HEADER_LEN = struct.calcsize(HEADER_FMT)
TYPE_LABELS = {0x01: "UNICAST", 0x02: "BROADCAST"}


def decode_payload(raw_bytes: bytes):
    if len(raw_bytes) < HEADER_LEN:
        return None
    version, msg_type, length = struct.unpack(HEADER_FMT, raw_bytes[:HEADER_LEN])
    if version != VERSION or len(raw_bytes) < HEADER_LEN + length:
        return None
    body = raw_bytes[HEADER_LEN : HEADER_LEN + length]
    if b"\x00" not in body:
        return None
    sender, text = body.split(b"\x00", 1)
    return msg_type, sender.decode("utf-8", errors="replace"), text.decode("utf-8", errors="replace")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--iface", required=True)
    args = p.parse_args()

    my_mac = get_if_hwaddr(args.iface).lower()
    print(f"Listening on {args.iface} ({my_mac}) for EtherType 0x{ETHERTYPE:04X}...")

    def on_frame(pkt):
        if Ether not in pkt or Raw not in pkt:
            return
        if pkt[Ether].src.lower() == my_mac:
            return
        parsed = decode_payload(bytes(pkt[Raw].load))
        if not parsed:
            return
        msg_type, sender, text = parsed
        label = TYPE_LABELS.get(msg_type, f"0x{msg_type:02X}")
        print(f"[{label}] {sender} ({pkt[Ether].src} -> {pkt[Ether].dst}): {text}", flush=True)

    sniff(iface=args.iface, filter=f"ether proto 0x{ETHERTYPE:04x}", prn=on_frame, store=False)


if __name__ == "__main__":
    main()