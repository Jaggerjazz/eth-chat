# Layer 2 Ethernet Chat

Custom EtherType `0x88B5` chat in Python + Scapy over Linux `veth` interfaces (no IP/TCP/UDP).

## Files

- `sender.py` — builds and transmits raw Layer 2 Ethernet frames (`type=0x88B5`) with `sendp()`.
- `receiver.py` — listens for `0x88B5` frames with `sniff()` and prints incoming messages.

## Requirements

- Linux (tested on Ubuntu in WSL)
- Python 3
- Scapy (`pip install scapy` or system package)
- `sudo` / root privileges for raw Layer 2 sockets
- Wireshark (optional, for frame inspection)

## 1. Create the `veth` Pair

```bash
sudo ip link add veth0 type veth peer name veth1
sudo ip link set veth0 up
sudo ip link set veth1 up
ip link show veth0
ip link show veth1
```

Note the `link/ether` MAC addresses for `veth0` and `veth1`. Neither interface needs an IP address.

## 2. Run the Chat

Start the receiver in terminal 1:

```bash
sudo python3 receiver.py
```

Start the sender in terminal 2:

```bash
sudo python3 sender.py
```

Frames go from `veth0` to `veth1` using the MAC addresses from `ip link`, with no IP configuration. Update the interface or MAC constants at the top of `sender.py` and `receiver.py` if your `veth` pair uses different values.

## 3. Inspect in Wireshark

Capture on `veth0` or `veth1` and apply the display filter:

```text
eth.type == 0x88b5
```

Each frame shows source/destination MAC addresses, EtherType `0x88B5`, and the message payload with no IP, TCP, or UDP headers.
