"""Builds samples/office.pcap: a made-up morning on a small network. Needs scapy."""

import gzip
import random
import ssl
import struct
import zlib
from pathlib import Path

from scapy.all import ARP, BOOTP, DHCP, DNS, DNSQR, DNSRR, ICMP, IP, TCP, UDP, Ether, IPerror, UDPerror, wrpcap

random.seed(7)
PC, ROUTER, WEB, SECURE = "192.168.10.24", "192.168.10.1", "203.0.113.80", "203.0.113.44"
PC_MAC, ROUTER_MAC = "02:00:00:00:10:24", "02:00:00:00:10:01"
packets, clock = [], [1_790_000_000.0]


def send(packet, wait=0.004):
    clock[0] += wait
    packet.time = clock[0]
    packets.append(packet)


def out(layer):
    return Ether(src=PC_MAC, dst=ROUTER_MAC) / layer


def back(layer):
    return Ether(src=ROUTER_MAC, dst=PC_MAC) / layer


def png(width=96, height=64):
    """A small striped flag, so there is a real picture to pull out of the capture."""
    rows = b"".join(b"\0" + b"".join(
        bytes((0, 56, 168) if y < height // 2 else (206, 17, 38)) if x > y * 0.6 and x > (height - y) * 0.6
        else b"\xff\xff\xff" for x in range(width)) for y in range(height))

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows, 0)) + chunk(b"IEND", b""))


class Connection:
    def __init__(self, server, port, source):
        self.a, self.b = (PC, source), (server, port)
        self.seq = {True: random.getrandbits(32), False: 0xFFFFFF00}  # the server's numbers will wrap
        self.emit(True, "S", options=[("MSS", 1460), ("SAckOK", b""), ("WScale", 7)])
        self.emit(False, "SA", options=[("MSS", 1460), ("WScale", 7)])
        self.emit(True, "A")

    def segment(self, up, flags, data=b"", options=()):
        (src, sport), (dst, dport) = (self.a, self.b) if up else (self.b, self.a)
        ack = 0 if flags == "S" else self.seq[not up]
        packet = IP(src=src, dst=dst, ttl=64 if up else 52, id=random.getrandbits(16), flags="DF") / TCP(
            sport=sport, dport=dport, flags=flags, seq=self.seq[up], ack=ack, window=502, options=list(options))
        self.seq[up] = (self.seq[up] + len(data) + (1 if set(flags) & set("SF") else 0)) % 2**32
        return (out if up else back)(packet / data if data else packet)

    def emit(self, up, flags, data=b"", options=()):
        send(self.segment(up, flags, data, options))

    def reply(self, data, shuffle=False):
        parts = [self.segment(False, "PA", data[i:i + 1400]) for i in range(0, len(data), 1400)]
        if shuffle and len(parts) > 4:
            parts[1], parts[3] = parts[3], parts[1]  # arrive in the wrong order
            parts.insert(5, parts[0].copy())  # and one is sent twice
        for part in parts:
            send(part, 0.001)
        self.emit(True, "A")

    def close(self):
        self.emit(True, "FA")
        self.emit(False, "FA")
        self.emit(True, "A")


def ask(name, address, source):
    send(out(IP(src=PC, dst=ROUTER) / UDP(sport=source, dport=53) / DNS(id=source, rd=1, qd=DNSQR(qname=name))))
    answers = {"an": DNSRR(rrname=name, ttl=300, rdata=address)} if address else {"rcode": 3}
    send(back(IP(src=ROUTER, dst=PC) / UDP(sport=53, dport=source)
              / DNS(id=source, qr=1, rd=1, ra=1, qd=DNSQR(qname=name), **answers)))


def client_hello(name):
    context = ssl.create_default_context()
    context.set_alpn_protocols(["h2", "http/1.1"])
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    try:
        context.wrap_bio(incoming, outgoing, server_hostname=name).do_handshake()
    except ssl.SSLWantReadError:
        return outgoing.read()


def server_hello():
    """Accepts TLS 1.3 with AES-128, then some bytes that stand in for encrypted data."""
    extensions = struct.pack(">HHH", 43, 2, 0x0304) + struct.pack(">HHHH", 51, 36, 29, 32) + random.randbytes(32)
    body = struct.pack(">H", 0x0303) + random.randbytes(32) + b"\x20" + random.randbytes(32)
    body += struct.pack(">HBH", 0x1301, 0, len(extensions)) + extensions
    message = b"\x02" + len(body).to_bytes(3, "big") + body
    return (struct.pack(">BHH", 22, 0x0303, len(message)) + message + b"\x14\x03\x03\x00\x01\x01"
            + struct.pack(">BHH", 23, 0x0303, 900) + random.randbytes(900))


raw_mac = bytes.fromhex(PC_MAC.replace(":", ""))
for kind, src, dst, given in (("discover", "0.0.0.0", "255.255.255.255", "0.0.0.0"), ("offer", ROUTER, PC, PC),
                              ("request", "0.0.0.0", "255.255.255.255", "0.0.0.0"), ("ack", ROUTER, PC, PC)):
    up = kind in ("discover", "request")
    options = [("message-type", kind), ("hostname", "reception-pc")] if up else [
        ("message-type", kind), ("subnet_mask", "255.255.255.0"), ("router", ROUTER), ("name_server", ROUTER),
        ("lease_time", 86400), ("server_id", ROUTER)]
    ether = Ether(src=PC_MAC, dst="ff:ff:ff:ff:ff:ff") if up else Ether(src=ROUTER_MAC, dst=PC_MAC)
    send(ether / IP(src=src, dst=dst) / UDP(sport=68 if up else 67, dport=67 if up else 68)
         / BOOTP(op=1 if up else 2, chaddr=raw_mac, xid=0x5150, yiaddr=given) / DHCP(options=[*options, "end"]), 0.03)

send(Ether(src=PC_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=PC_MAC, psrc=PC, pdst=ROUTER))
send(back(ARP(op=2, hwsrc=ROUTER_MAC, psrc=ROUTER, hwdst=PC_MAC, pdst=PC)))
for number in range(3):
    send(out(IP(src=PC, dst=ROUTER) / ICMP(id=77, seq=number) / b"abcdefghijklmnop"), 1)
    send(back(IP(src=ROUTER, dst=PC) / ICMP(type=0, id=77, seq=number) / b"abcdefghijklmnop"))

ask("intranet.example", WEB, 50101)
page = b"<!doctype html><title>Notice board</title><h1>Flag ceremony, Monday 7:30</h1><img src=flag.png>"
picture = png()
web = Connection(WEB, 80, 51000)
web.emit(True, "PA", b"GET / HTTP/1.1\r\nHost: intranet.example\r\nUser-Agent: sample/1.0\r\n\r\n")
packed = gzip.compress(page, mtime=0)
web.reply(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n"
          + b"".join(b"%x\r\n%s\r\n" % (len(part), part) for part in (packed[:40], packed[40:])) + b"0\r\n\r\n")
web.emit(True, "PA", b"GET /flag.png HTTP/1.1\r\nHost: intranet.example\r\nUser-Agent: sample/1.0\r\n\r\n")
web.reply(b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: %d\r\n\r\n" % len(picture) + picture, True)
web.close()

ask("portal.example", SECURE, 50102)
secure = Connection(SECURE, 443, 51001)
hello = client_hello("portal.example")
secure.emit(True, "A", hello[:1400])  # too big for one packet, like the ones browsers send today
secure.emit(True, "PA", hello[1400:])
secure.reply(server_hello())
secure.close()

ask("printer.example", None, 50103)
probe = IP(src=PC, dst=ROUTER) / UDP(sport=50104, dport=161) / b"status?"
send(out(probe))
send(back(IP(src=ROUTER, dst=PC) / ICMP(type=3, code=3) / IPerror(bytes(probe[IP])[:20])
          / UDPerror(bytes(probe[UDP])[:8])))

target = Path(__file__).resolve().parents[1] / "samples" / "office.pcap"
wrpcap(str(target), packets)
print(f"Wrote {len(packets)} packets to {target}")
