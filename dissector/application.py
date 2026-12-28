"""Application protocols: DNS, DHCP, HTTP and the readable part of TLS."""

import hashlib
import ipaddress
import re
import struct

from .packet import Layer

DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
             41: "OPT", 43: "DS", 46: "RRSIG", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 255: "ANY"}
DNS_ERRORS = {1: "format error", 2: "server failure", 3: "no such name", 4: "not implemented", 5: "refused"}
DHCP_TYPES = {1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK", 6: "NAK", 7: "Release", 8: "Inform"}
HTTP_START = re.compile(rb"^(?:(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|CONNECT|TRACE) (\S+) HTTP/1\.[01]"
                        rb"|HTTP/1\.[01] (\d{3})(?: ([^\r\n]*))?)\r?\n")
TLS_VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
TLS_RECORDS = {20: "Change cipher spec", 21: "Alert", 22: "Handshake", 23: "Application data"}
TLS_CIPHERS = {0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
               0x1303: "TLS_CHACHA20_POLY1305_SHA256", 0xC02B: "ECDHE_ECDSA_AES_128_GCM_SHA256",
               0xC02C: "ECDHE_ECDSA_AES_256_GCM_SHA384", 0xC02F: "ECDHE_RSA_AES_128_GCM_SHA256",
               0xC030: "ECDHE_RSA_AES_256_GCM_SHA384", 0xCCA8: "ECDHE_RSA_CHACHA20_POLY1305",
               0xCCA9: "ECDHE_ECDSA_CHACHA20_POLY1305"}


def over_udp(packet, data, start, source, target):
    ports = {source, target}
    if ports & {53, 5353, 5355}:
        return _try(dns, packet, data, start)
    if ports & {67, 68}:
        return _try(dhcp, packet, data, start)
    return False


def over_tcp(packet, data, start, source, target):
    if 53 in (source, target) and len(data) > 2:
        return _try(dns, packet, data[2:], start + 2)  # over TCP a two-byte length comes first
    # These two are recognised by content, because both run on any port.
    if HTTP_START.match(data):
        return _try(http, packet, data, start)
    if len(data) >= 6 and data[0] in TLS_RECORDS and data[1] == 3 and data[2] <= 4:
        return _try(tls, packet, data, start)
    return False


def _try(reader, packet, data, start):
    """Run a reader. Anything malformed is shown as plain data, it must never stop the program."""
    count, note = len(packet.layers), packet.note
    try:
        reader(packet, data, start)
        return True
    except (IndexError, ValueError, struct.error):
        del packet.layers[count:]
        packet.note = note
        return False


# -- DNS --------------------------------------------------------------------

def dns_name(data, pos):
    """Read a name, following compression pointers. Returns (name, position after it)."""
    labels, after, limit = [], None, len(data)
    while True:
        size = data[pos]
        if size & 0xC0 == 0xC0:
            target = (size & 0x3F) << 8 | data[pos + 1]
            after = pos + 2 if after is None else after
            # Pointers may only go backwards. Without this rule a crafted packet loops forever.
            if target >= limit or target >= pos:
                raise ValueError("bad compression pointer")
            pos = limit = target
        elif size & 0xC0:
            raise ValueError("bad label")
        elif size == 0:
            return ".".join(labels) or ".", pos + 1 if after is None else after
        else:
            if pos + 1 + size > len(data):
                raise ValueError("name runs past the end")
            labels.append("".join(chr(c) if 33 <= c < 127 else f"\\{c:03d}" for c in data[pos + 1:pos + 1 + size]))
            pos += 1 + size


def dns_value(data, pos, kind, size):
    raw = data[pos:pos + size]
    if len(raw) < size:
        raise ValueError("record runs past the end")
    if kind == 1 and size == 4:
        return str(ipaddress.IPv4Address(raw))
    if kind == 28 and size == 16:
        return str(ipaddress.IPv6Address(raw))
    if kind in (2, 5, 12):
        return dns_name(data, pos)[0]
    if kind == 15:
        return f"{struct.unpack_from('>H', raw)[0]} {dns_name(data, pos + 2)[0]}"
    if kind == 33:
        priority, weight, port = struct.unpack_from(">3H", raw)
        return f"{priority} {weight} {port} {dns_name(data, pos + 6)[0]}"
    if kind == 6:
        server, at = dns_name(data, pos)
        return f"{server} {dns_name(data, at)[0]}"
    if kind == 16:
        parts, at = [], 0
        while at < size:
            parts.append(raw[at + 1:at + 1 + raw[at]].decode("utf-8", "replace"))
            at += 1 + raw[at]
        return "".join(parts)
    return raw.hex()


def dns(packet, data, start):
    ident, flags, *counts = struct.unpack_from(">6H", data)
    if sum(counts) > 2000:
        raise ValueError("too many records")
    layer = Layer("dns", "DNS", start, start + len(data))
    response = bool(flags & 0x8000)
    layer.add("dns.id", "ID", ident, f"0x{ident:04x}")
    layer.add("dns.response", "Response", response)
    layer.add("dns.rcode", "Result", flags & 15, DNS_ERRORS.get(flags & 15, "no error"))
    pos, questions, answers = 12, [], []
    for _ in range(counts[0]):
        name, pos = dns_name(data, pos)
        kind = struct.unpack_from(">H", data, pos)[0]
        pos += 4
        questions.append(f"{DNS_TYPES.get(kind, kind)} {name}")
        layer.add("dns.qry.name", "Question", name, f"{name}, type {DNS_TYPES.get(kind, kind)}")
        layer.add("dns.qry.type", "Question type", kind, DNS_TYPES.get(kind))
    for section, count in zip(("Answer", "Authority", "Additional"), counts[1:], strict=True):
        for _ in range(count):
            name, pos = dns_name(data, pos)
            kind, _, ttl, size = struct.unpack_from(">HHIH", data, pos)
            value = dns_value(data, pos + 10, kind, size)
            pos += 10 + size
            if kind == 41:
                continue  # EDNS settings, not a real record
            text = f"{name}, {DNS_TYPES.get(kind, kind)} {value}, valid for {ttl} s"
            layer.add(f"dns.{section.lower()}", section, value, text)
            if section == "Answer":
                answers.append(value)
                if kind in (1, 28):
                    layer.add("dns.a", "Address", ipaddress.ip_address(value))
    packet.layers.append(layer)
    asked = ", ".join(questions)
    if not response:
        packet.note = f"Query {asked}"
    elif flags & 15:
        packet.note = f"Response {asked}: {DNS_ERRORS.get(flags & 15, 'error')}"
    else:
        packet.note = f"Response {asked}: {', '.join(answers) or 'no answer'}"


# -- DHCP -------------------------------------------------------------------

def dhcp(packet, data, start):
    if len(data) < 240 or data[236:240] != b"\x63\x82\x53\x63":
        raise ValueError("not DHCP")
    options, pos = {}, 240
    while pos < len(data) and data[pos] != 255:
        if data[pos] == 0:
            pos += 1
            continue
        size = data[pos + 1]
        options[data[pos]] = options.get(data[pos], b"") + data[pos + 2:pos + 2 + size]
        pos += 2 + size
    layer = Layer("dhcp", "DHCP", start, start + len(data))
    kind = options.get(53, b"\0")[0]
    name = DHCP_TYPES.get(kind, "message")
    layer.add("dhcp.type", "Message", kind, f"{kind} {name}")
    client = ":".join(f"{byte:02x}" for byte in data[28:34])
    layer.add("dhcp.client", "Client MAC", client)
    given = ipaddress.IPv4Address(data[16:20])
    if int(given):
        layer.add("dhcp.ip", "Address given", given)
    if 12 in options:
        layer.add("dhcp.hostname", "Host name", options[12].decode("utf-8", "replace"))
    for code, key, label in ((50, "requested", "Address asked for"), (1, "mask", "Subnet mask"),
                             (3, "router", "Router"), (6, "dns", "DNS server"), (54, "server", "DHCP server")):
        value = options.get(code, b"")
        for at in range(0, len(value) - 3, 4):
            layer.add(f"dhcp.{key}", label, ipaddress.IPv4Address(value[at:at + 4]))
    if len(options.get(51, b"")) == 4:
        layer.add("dhcp.lease", "Lease time", int.from_bytes(options[51], "big"))
    packet.layers.append(layer)
    packet.note = f"{name} from {client}" + (f", address {given}" if int(given) else "")


# -- HTTP -------------------------------------------------------------------

def http_head(data):
    """Parse a request or status line and the headers. Returns (match, headers, size) or None if incomplete."""
    match = HTTP_START.match(data)
    if not match:
        return None
    end = re.search(rb"\r?\n\r?\n", data[match.end() - 2:])
    if not end:
        return None
    size = match.end() - 2 + end.end()
    headers = []
    for line in data[match.end():size].decode("latin-1").splitlines():
        name, colon, value = line.partition(":")
        if colon:
            headers.append((name.strip(), value.strip()))
    return match, headers, size


def http(packet, data, start):
    layer = Layer("http", "HTTP", start, start + len(data))
    method, target, status, reason = (part.decode("latin-1") if part is not None else None
                                      for part in HTTP_START.match(data).groups())
    if method:
        layer.add("http.request.method", "Method", method)
        layer.add("http.request.uri", "Path", target)
        packet.note = f"{method} {target}"
    else:
        layer.add("http.response.code", "Status", int(status), f"{status} {reason or ''}".strip())
        packet.note = f"{status} {reason or ''}".strip()
    head = http_head(data)
    for name, value in head[1] if head else []:
        layer.add(f"http.{name.lower().replace('-', '_')}", name, value)
    if head:
        layer.add("http.body_len", "Body in this packet", len(data) - head[2])
    packet.layers.append(layer)


# -- TLS --------------------------------------------------------------------

def is_grease(value):
    """Chrome adds made-up values such as 0x3a3a so servers learn to ignore what they do not know."""
    return value & 0x0F0F == 0x0A0A and value >> 8 == value & 0xFF


def ja3(version, ciphers, extensions, groups, formats):
    """JA3 names a TLS client by what it offers. The same program gives the same hash on any site."""
    lists = [[str(v) for v in values if not is_grease(v)] for values in (ciphers, extensions, groups)]
    lists.append([str(v) for v in formats])
    text = ",".join([str(version), *("-".join(values) for values in lists)])
    return hashlib.md5(text.encode(), usedforsecurity=False).hexdigest()


def client_hello(body, complete=True):
    """Read a ClientHello, which is sent before encryption starts.

    Newer browsers send large ones that need two packets. With complete=False this returns what the first
    part shows, without a JA3 hash.
    """
    version = struct.unpack_from(">H", body)[0]
    pos = 34
    pos += 1 + body[pos]  # session ID
    size = struct.unpack_from(">H", body, pos)[0]
    ciphers = list(struct.unpack_from(f">{size // 2}H", body, pos + 2))
    pos += 2 + size
    pos += 1 + body[pos]  # compression methods
    hello = {"version": version, "ciphers": ciphers, "name": None, "alpn": [], "versions": []}
    extensions, groups, formats = [], [], b""
    end = min(len(body), pos + 2 + struct.unpack_from(">H", body, pos)[0]) if pos + 2 <= len(body) else pos
    pos += 2
    while pos + 4 <= end:
        kind, size = struct.unpack_from(">HH", body, pos)
        if pos + 4 + size > len(body):
            if complete:
                raise ValueError("extension runs past the end")
            break
        value = body[pos + 4:pos + 4 + size]
        extensions.append(kind)
        if kind == 0 and size > 5:
            length = struct.unpack_from(">H", value, 3)[0]
            hello["name"] = value[5:5 + length].decode("ascii", "replace")
        elif kind == 10:
            groups = struct.unpack_from(f">{(size - 2) // 2}H", value, 2)
        elif kind == 11:
            formats = value[1:]
        elif kind == 16:
            at = 2
            while at < size:
                hello["alpn"].append(value[at + 1:at + 1 + value[at]].decode("ascii", "replace"))
                at += 1 + value[at]
        elif kind == 43:
            hello["versions"] = [v for v in struct.unpack_from(f">{(size - 1) // 2}H", value, 1) if not is_grease(v)]
        pos += 4 + size
    hello["ja3"] = ja3(version, ciphers, extensions, groups, formats) if complete else None
    return hello


def server_hello(body):
    version = struct.unpack_from(">H", body)[0]
    pos = 35 + body[34]
    cipher = struct.unpack_from(">H", body, pos)[0]
    pos += 5
    while pos + 4 <= len(body):
        kind, size = struct.unpack_from(">HH", body, pos)
        if kind == 43 and size == 2:  # TLS 1.3 keeps the old field at 1.2 and puts the real version here
            version = struct.unpack_from(">H", body, pos + 4)[0]
        pos += 4 + size
    return version, cipher


def tls(packet, data, start):
    layer = Layer("tls", "TLS", start, start + len(data))
    notes, pos = [], 0
    while pos + 5 <= len(data) and data[pos] in TLS_RECORDS and data[pos + 1] == 3:
        kind, version, size = struct.unpack_from(">BHH", data, pos)
        body = data[pos + 5:pos + 5 + size]
        name = TLS_RECORDS[kind]
        layer.add("tls.record.type", "Record", kind, f"{name}, {size} bytes")
        if kind == 22 and len(body) >= 40 and body[0] in (1, 2):
            length = int.from_bytes(body[1:4], "big")
            complete = len(body) >= 4 + length
            if body[0] == 1:
                hello = client_hello(body[4:4 + length], complete)
                add_hello(layer, hello)
                name = "Client hello" + (f" for {hello['name']}" if hello["name"] else "")
                name += "" if complete else ", continues in the next packet"
            elif complete:
                version, cipher = server_hello(body[4:4 + length])
                layer.add("tls.version", "Version chosen", version, TLS_VERSIONS.get(version))
                layer.add("tls.cipher", "Cipher chosen", cipher, TLS_CIPHERS.get(cipher, f"0x{cipher:04x}"))
                name = f"Server hello, {TLS_VERSIONS.get(version, 'unknown version')}"
        notes.append(name)
        pos += 5 + size
    packet.layers.append(layer)
    packet.note = ", ".join(notes)


def add_hello(layer, hello):
    if hello["name"]:
        layer.add("tls.sni", "Server name", hello["name"])
    for protocol in hello["alpn"]:
        layer.add("tls.alpn", "Protocol offered", protocol)
    for version in hello["versions"] or [hello["version"]]:
        layer.add("tls.offered", "Version offered", version, TLS_VERSIONS.get(version))
    layer.add("tls.ciphers", "Ciphers offered", len(hello["ciphers"]))
    if hello["ja3"]:
        layer.add("tls.ja3", "JA3", hello["ja3"])
