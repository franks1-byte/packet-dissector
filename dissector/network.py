"""Link, network and transport layers: Ethernet up to TCP and UDP."""

import ipaddress
import struct

from . import application
from .packet import Layer, Packet

ETHER_TYPES = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6", 0x8100: "VLAN", 0x88A8: "VLAN (outer)",
               0x88CC: "LLDP", 0x888E: "802.1X"}
IP_PROTOCOLS = {1: "ICMP", 2: "IGMP", 4: "IPv4", 6: "TCP", 17: "UDP", 41: "IPv6", 47: "GRE", 50: "ESP",
                58: "ICMPv6", 89: "OSPF", 132: "SCTP"}
TCP_FLAGS = ((0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"), (0x04, "RST"), (0x08, "PSH"), (0x20, "URG"),
             (0x40, "ECE"), (0x80, "CWR"))
ICMP_TYPES = {0: "Echo reply", 3: "Destination unreachable", 4: "Source quench", 5: "Redirect",
              8: "Echo request", 11: "Time exceeded", 12: "Parameter problem"}
UNREACHABLE = {0: "network", 1: "host", 2: "protocol", 3: "port", 4: "fragmentation needed", 13: "filtered"}
ICMP6_TYPES = {1: "Destination unreachable", 2: "Packet too big", 3: "Time exceeded", 4: "Parameter problem",
               128: "Echo request", 129: "Echo reply", 133: "Router solicitation", 134: "Router advertisement",
               135: "Neighbor solicitation", 136: "Neighbor advertisement"}


class Short(Exception):
    """The data ended before the header did."""


def mac(data):
    return ":".join(f"{byte:02x}" for byte in data)


def need(data, pos, count):
    if len(data) - pos < count:
        raise Short


def checksum(data):
    """The Internet checksum. Over a header that includes a correct checksum, the result is 0."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def dissect(frame):
    packet = Packet(frame, [])
    start = {0: null_loopback, 1: ethernet, 101: raw_ip, 113: linux_cooked, 276: linux_cooked_2}.get(frame.link_type)
    if start is None:
        packet.note = f"Link type {frame.link_type} is not supported"
        return packet
    try:
        start(packet, frame.data, 0)
    except Short:
        packet.note = (packet.note + " [cut short]").strip()
    return packet


# -- link layer -------------------------------------------------------------

def ethernet(packet, data, pos):
    need(data, pos, 14)
    kind = struct.unpack_from(">H", data, pos + 12)[0]
    layer = Layer("eth", "Ethernet", pos, pos + 14)
    layer.add("eth.dst", "Destination", mac(data[pos:pos + 6]))
    layer.add("eth.src", "Source", mac(data[pos + 6:pos + 12]))
    if kind < 0x600:
        layer.add("eth.len", "Length", kind)  # the older 802.3 format
    else:
        layer.add("eth.type", "Type", kind, f"0x{kind:04x} {ETHER_TYPES.get(kind, '')}".strip())
    packet.layers.append(layer)
    by_ether_type(packet, data, pos + 14, kind)


def by_ether_type(packet, data, pos, kind):
    if kind in (0x8100, 0x88A8):
        need(data, pos, 4)
        tag, inner = struct.unpack_from(">HH", data, pos)
        layer = Layer("vlan", "VLAN tag", pos, pos + 4)
        layer.add("vlan.id", "VLAN", tag & 0xFFF)
        layer.add("vlan.priority", "Priority", tag >> 13)
        packet.layers.append(layer)
        by_ether_type(packet, data, pos + 4, inner)
    elif kind == 0x0800:
        ipv4(packet, data, pos)
    elif kind == 0x86DD:
        ipv6(packet, data, pos)
    elif kind == 0x0806:
        arp(packet, data, pos)
    else:
        rest(packet, data, pos, len(data))
        packet.note = ETHER_TYPES.get(kind, f"EtherType 0x{kind:04x}" if kind >= 0x600 else "802.3 frame")


def linux_cooked(packet, data, pos):
    need(data, pos, 16)
    kind = struct.unpack_from(">H", data, pos + 14)[0]
    packet.layers.append(Layer("sll", "Linux cooked capture", pos, pos + 16))
    by_ether_type(packet, data, pos + 16, kind)


def linux_cooked_2(packet, data, pos):
    need(data, pos, 20)
    kind = struct.unpack_from(">H", data, pos)[0]
    packet.layers.append(Layer("sll", "Linux cooked capture v2", pos, pos + 20))
    by_ether_type(packet, data, pos + 20, kind)


def null_loopback(packet, data, pos):
    need(data, pos, 5)
    packet.layers.append(Layer("null", "Loopback", pos, pos + 4))
    raw_ip(packet, data, pos + 4)


def raw_ip(packet, data, pos):
    need(data, pos, 1)
    if data[pos] >> 4 == 6:
        ipv6(packet, data, pos)
    else:
        ipv4(packet, data, pos)


def arp(packet, data, pos):
    need(data, pos, 28)
    _, _, _, _, operation = struct.unpack_from(">HHBBH", data, pos)
    layer = Layer("arp", "ARP", pos, pos + 28)
    layer.add("arp.opcode", "Operation", operation, {1: "1 request", 2: "2 reply"}.get(operation))
    sender, target = (ipaddress.IPv4Address(data[pos + at:pos + at + 4]) for at in (14, 24))
    layer.add("arp.src", "Sender IP", sender)
    layer.add("arp.src.hw", "Sender MAC", mac(data[pos + 8:pos + 14]))
    layer.add("arp.dst", "Target IP", target)
    layer.add("arp.dst.hw", "Target MAC", mac(data[pos + 18:pos + 24]))
    packet.layers.append(layer)
    if operation == 1:
        packet.note = f"Who has {target}? Tell {sender}"
    else:
        packet.note = f"{sender} is at {layer.get('arp.src.hw')}"


# -- network layer ----------------------------------------------------------

def ipv4(packet, data, pos, quoted=False):
    need(data, pos, 20)
    size = (data[pos] & 15) * 4
    if data[pos] >> 4 != 4 or size < 20:
        raise Short
    need(data, pos, size)
    _, tos, length, ident, fragment, ttl, protocol, check = struct.unpack_from(">BBHHHBBH", data, pos)
    offset = (fragment & 0x1FFF) * 8
    more = bool(fragment & 0x2000)
    layer = Layer("ip", "IPv4", pos, pos + size)
    layer.add("ip.src", "Source", ipaddress.IPv4Address(data[pos + 12:pos + 16]))
    layer.add("ip.dst", "Destination", ipaddress.IPv4Address(data[pos + 16:pos + 20]))
    layer.add("ip.len", "Total length", length)
    layer.add("ip.id", "Identification", ident)
    layer.add("ip.dsfield", "DS field", tos)
    layer.add("ip.df", "Don't fragment", bool(fragment & 0x4000))
    layer.add("ip.mf", "More fragments", more)
    layer.add("ip.frag_offset", "Fragment offset", offset)
    layer.add("ip.ttl", "Time to live", ttl)
    layer.add("ip.proto", "Protocol", protocol, f"{protocol} {IP_PROTOCOLS.get(protocol, '')}".strip())
    good = checksum(data[pos:pos + size]) == 0
    layer.add("ip.checksum", "Header checksum", check, f"0x{check:04x} {'correct' if good else 'WRONG'}")
    layer.add("ip.checksum.ok", "Checksum is correct", good)
    packet.layers.append(layer)
    # Short Ethernet frames are padded to 60 bytes. The IP length says where the real data ends. It is 0
    # when the network card splits large packets by itself.
    end = min(len(data), pos + length) if length else len(data)
    if offset:
        rest(packet, data, pos + size, end)
        packet.note = f"Fragment of IP packet {ident}, offset {offset}"
        return
    transport(packet, data, pos + size, end, protocol, quoted or more)
    if more:
        packet.note = f"First fragment of IP packet {ident}. {packet.note}"


def ipv6(packet, data, pos, quoted=False):
    need(data, pos, 40)
    first, length, protocol, hops = struct.unpack_from(">IHBB", data, pos)
    layer = Layer("ipv6", "IPv6", pos, pos + 40)
    layer.add("ipv6.src", "Source", ipaddress.IPv6Address(data[pos + 8:pos + 24]))
    layer.add("ipv6.dst", "Destination", ipaddress.IPv6Address(data[pos + 24:pos + 40]))
    layer.add("ipv6.flow", "Flow label", first & 0xFFFFF)
    layer.add("ipv6.plen", "Payload length", length)
    layer.add("ipv6.hlim", "Hop limit", hops)
    packet.layers.append(layer)
    end = min(len(data), pos + 40 + length) if length else len(data)
    pos += 40
    offset = 0
    # Optional headers sit between IPv6 and TCP or UDP. Each one names the next.
    while protocol in (0, 43, 44, 51, 60):
        need(data, pos, 8)
        following = data[pos]
        if protocol == 44:
            offset = struct.unpack_from(">H", data, pos + 2)[0] & 0xFFF8
            quoted = True
            size = 8
        else:
            size = (data[pos + 1] + 2) * 4 if protocol == 51 else (data[pos + 1] + 1) * 8
        protocol, pos = following, pos + size
    layer.end = min(pos, len(data))
    layer.add("ipv6.nxt", "Protocol", protocol, f"{protocol} {IP_PROTOCOLS.get(protocol, '')}".strip())
    if offset:
        rest(packet, data, pos, end)
        packet.note = f"IPv6 fragment, offset {offset}"
    else:
        transport(packet, data, pos, end, protocol, quoted)


def transport(packet, data, pos, end, protocol, partial=False):
    handler = {1: icmp, 6: tcp, 17: udp, 58: icmp6}.get(protocol)
    if handler:
        handler(packet, data[:end], pos, partial)
    elif protocol == 4:
        ipv4(packet, data[:end], pos, partial)
    elif protocol == 41:
        ipv6(packet, data[:end], pos, partial)
    else:
        rest(packet, data, pos, end)
        packet.note = IP_PROTOCOLS.get(protocol, f"IP protocol {protocol}")


def icmp(packet, data, pos, partial):
    need(data, pos, 8)
    kind, code, check = struct.unpack_from(">BBH", data, pos)
    layer = Layer("icmp", "ICMP", pos, pos + 8)
    name = ICMP_TYPES.get(kind, f"type {kind}")
    layer.add("icmp.type", "Type", kind, f"{kind} {name}")
    layer.add("icmp.code", "Code", code)
    layer.add("icmp.checksum", "Checksum", check, f"0x{check:04x}")
    packet.layers.append(layer)
    if kind in (0, 8):
        ident, sequence = struct.unpack_from(">HH", data, pos + 4)
        layer.add("icmp.ident", "Identifier", ident)
        layer.add("icmp.seq", "Sequence", sequence)
        packet.note = f"{name}, id {ident}, sequence {sequence}"
        packet.payload = data[pos + 8:]
        rest(packet, data, pos + 8, len(data))
    elif kind in (3, 4, 5, 11, 12):
        # Errors carry the start of the packet that caused them.
        try:
            ipv4(packet, data, pos + 8, quoted=True)
        except Short:
            pass
        packet.payload = b""
        reason = f" ({UNREACHABLE[code]})" if kind == 3 and code in UNREACHABLE else ""
        packet.note = name + reason
    else:
        packet.note = name


def icmp6(packet, data, pos, partial):
    need(data, pos, 4)
    kind, code, check = struct.unpack_from(">BBH", data, pos)
    name = ICMP6_TYPES.get(kind, f"type {kind}")
    layer = Layer("icmpv6", "ICMPv6", pos, len(data))
    layer.add("icmpv6.type", "Type", kind, f"{kind} {name}")
    layer.add("icmpv6.code", "Code", code)
    layer.add("icmpv6.checksum", "Checksum", check, f"0x{check:04x}")
    packet.layers.append(layer)
    packet.note = name
    if kind in (135, 136) and len(data) - pos >= 24:
        target = ipaddress.IPv6Address(data[pos + 8:pos + 24])
        layer.add("icmpv6.target", "Target", target)
        packet.note += f" for {target}"


# -- transport layer --------------------------------------------------------

def segment_checksum(packet, data, pos, protocol):
    """True, False, or None when it cannot be known because bytes are missing."""
    if packet.frame.length > len(packet.frame.data):
        return None
    ip = next(layer for layer in reversed(packet.layers) if layer.name in ("ip", "ipv6"))
    source, target = ip.get(f"{ip.name}.src").packed, ip.get(f"{ip.name}.dst").packed
    segment = data[pos:]
    # The checksum also covers a "pseudo header" with the IP addresses, which are not in the segment.
    pseudo = source + target + struct.pack(">II", len(segment), protocol)
    return checksum(pseudo + segment) == 0


def tcp(packet, data, pos, partial):
    need(data, pos, 8 if partial else 20)
    source, target = struct.unpack_from(">HH", data, pos)
    layer = Layer("tcp", "TCP", pos, min(pos + 20, len(data)))
    layer.add("tcp.srcport", "Source port", source)
    layer.add("tcp.dstport", "Destination port", target)
    layer.add("tcp.seq", "Sequence number", struct.unpack_from(">I", data, pos + 4)[0])
    packet.layers.append(layer)
    packet.note = f"{source} > {target}"
    need(data, pos, 20)
    ack, size, flags, window, check, urgent = struct.unpack_from(">IBBHHH", data, pos + 8)
    size = (size >> 4) * 4
    if size < 20:
        raise Short
    need(data, pos, size)
    layer.end = pos + size
    names = [name for bit, name in TCP_FLAGS if flags & bit]
    layer.add("tcp.ack", "Acknowledgment number", ack)
    layer.add("tcp.flags", "Flags", flags, f"0x{flags:02x} {', '.join(names)}")
    for bit, name in TCP_FLAGS:
        layer.add(f"tcp.flags.{name.lower()}", name, bool(flags & bit))
    layer.add("tcp.window", "Window", window)
    if urgent:
        layer.add("tcp.urgent", "Urgent pointer", urgent)
    if not partial:
        good = segment_checksum(packet, data, pos, 6)
        state = {True: "correct", False: "WRONG", None: "not checked"}[good]
        layer.add("tcp.checksum", "Checksum", check, f"0x{check:04x} {state}")
        if good is not None:
            layer.add("tcp.checksum.ok", "Checksum is correct", good)
    tcp_options(layer, data[pos + 20:pos + size])
    payload = data[pos + size:]
    layer.add("tcp.len", "Payload length", len(payload))
    packet.note = f"{source} > {target} [{', '.join(names)}] seq {layer.get('tcp.seq')}, {len(payload)} bytes"
    if payload and not partial:
        packet.payload = payload
        if not application.over_tcp(packet, payload, pos + size, source, target):
            rest(packet, data, pos + size, len(data))


def tcp_options(layer, data):
    pos = 0
    while pos < len(data) and data[pos] != 0:
        if data[pos] == 1:
            pos += 1
            continue
        size = data[pos + 1] if pos + 1 < len(data) else 0
        if size < 2 or pos + size > len(data):
            break
        value = data[pos + 2:pos + size]
        if data[pos] == 2 and size == 4:
            layer.add("tcp.options.mss", "Maximum segment size", int.from_bytes(value, "big"))
        elif data[pos] == 3 and size == 3:
            layer.add("tcp.options.wscale", "Window scale", value[0])
        elif data[pos] == 4:
            layer.add("tcp.options.sack_perm", "Selective ACK permitted", True)
        elif data[pos] == 8 and size == 10:
            layer.add("tcp.options.timestamp", "Timestamp", int.from_bytes(value[:4], "big"))
        pos += size


def udp(packet, data, pos, partial):
    need(data, pos, 8)
    source, target, length, check = struct.unpack_from(">4H", data, pos)
    layer = Layer("udp", "UDP", pos, pos + 8)
    layer.add("udp.srcport", "Source port", source)
    layer.add("udp.dstport", "Destination port", target)
    layer.add("udp.length", "Length", length)
    packet.layers.append(layer)
    packet.note = f"{source} > {target}, {max(0, length - 8)} bytes"
    if partial:
        return
    if check == 0:
        layer.add("udp.checksum", "Checksum", 0, "not used")
    else:
        good = segment_checksum(packet, data, pos, 17)
        state = {True: "correct", False: "WRONG", None: "not checked"}[good]
        layer.add("udp.checksum", "Checksum", check, f"0x{check:04x} {state}")
        if good is not None:
            layer.add("udp.checksum.ok", "Checksum is correct", good)
    payload = data[pos + 8:pos + length] if length >= 8 else data[pos + 8:]
    packet.payload = payload
    if payload and not application.over_udp(packet, payload, pos + 8, source, target):
        rest(packet, data, pos + 8, pos + 8 + len(payload))


def rest(packet, data, start, end):
    if end > start:
        layer = Layer("data", "Data", start, end)
        layer.add("data.len", "Length", end - start)
        packet.layers.append(layer)
