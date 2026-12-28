"""TCP streams: putting segments back in order, and finding files sent over HTTP."""

import re
import struct
import zlib
from dataclasses import dataclass, field

from .application import client_hello, http_head, server_hello


@dataclass
class Side:
    address: tuple
    next: int = None  # the sequence number expected next, counted without wrapping
    waiting: dict = field(default_factory=dict)
    closed: bool = False

    def unwrap(self, number):
        """Sequence numbers wrap at 2**32. Pick the full number closest to where the stream is now."""
        distance = (number - self.next + 0x80000000) % 0x100000000 - 0x80000000
        return self.next + distance


@dataclass
class Stream:
    number: int
    client: Side
    server: Side
    start: float
    end: float = 0.0
    packets: int = 0
    chunks: list = field(default_factory=list)  # (from client?, bytes) in the order they became readable
    missing: int = 0  # bytes that were never captured
    repeated: int = 0  # bytes sent more than once

    def data(self, from_client):
        return b"".join(data for side, data in self.chunks if side == from_client)

    @property
    def name(self):
        return f"{address_text(self.client.address)} > {address_text(self.server.address)}"


def address_text(address):
    host, port = address
    return f"[{host}]:{port}" if ":" in str(host) else f"{host}:{port}"


def endpoints(packet):
    ip = packet.layer("ip") or packet.layer("ipv6")
    layer = packet.layer("tcp") or packet.layer("udp")
    if ip is None or layer is None or packet.layer("icmp"):
        return None
    return ((ip.get(f"{ip.name}.src"), layer.get(f"{layer.name}.srcport")),
            (ip.get(f"{ip.name}.dst"), layer.get(f"{layer.name}.dstport")))


def follow_all(packets):
    """Group TCP packets into streams, each with its data reassembled."""
    streams, active = [], {}
    for packet in packets:
        layer, ends = packet.layer("tcp"), endpoints(packet)
        if layer is None or ends is None or layer.get("tcp.flags") is None:
            continue
        syn, ack = layer.get("tcp.flags.syn"), layer.get("tcp.flags.ack")
        key = frozenset(ends)
        stream = active.get(key)
        # A new SYN on a closed connection means the port is being used again.
        reused = stream and syn and not ack and stream.client.closed and stream.server.closed
        if stream is None or reused:
            first, second = (ends[1], ends[0]) if syn and ack else ends
            if not syn and ends[0][1] < ends[1][1]:
                first, second = ends[1], ends[0]  # joined late: guess that the lower port is the server
            stream = Stream(len(streams), Side(first), Side(second), packet.frame.time)
            streams.append(stream)
            active[key] = stream
        stream.packets += 1
        stream.end = packet.frame.time
        _segment(stream, packet, layer, ends[0] == stream.client.address)
    for stream in streams:
        for side in (stream.client, stream.server):
            _flush(stream, side)
    return streams


def _segment(stream, packet, layer, from_client):
    side = stream.client if from_client else stream.server
    sequence = layer.get("tcp.seq")
    if layer.get("tcp.flags.syn"):
        if side.next is None:
            side.next = sequence + 1  # the SYN itself uses up one number
        return
    if side.next is None:
        side.next = sequence
    if layer.get("tcp.flags.rst"):
        stream.client.closed = stream.server.closed = True
        return
    if layer.get("tcp.flags.fin"):
        side.closed = True
    if packet.payload:
        start = side.unwrap(sequence)
        keep = side.waiting.get(start)
        if start + len(packet.payload) <= side.next:
            stream.repeated += len(packet.payload)
        elif keep is None or len(packet.payload) > len(keep):
            side.waiting[start] = packet.payload
        _deliver(stream, side, from_client)


def _deliver(stream, side, from_client):
    while side.waiting:
        start = min(side.waiting)
        if start > side.next:
            return  # something in between has not arrived yet
        data = side.waiting.pop(start)
        fresh = data[side.next - start:]
        stream.repeated += len(data) - len(fresh)
        if fresh:
            side.next += len(fresh)
            stream.chunks.append((from_client, fresh))


def _flush(stream, side):
    """At the end of the capture, skip over holes so that what came after them is still shown."""
    from_client = side is stream.client
    while side.waiting:
        start = min(side.waiting)
        if start > side.next:
            stream.missing += start - side.next
            side.next = start
        _deliver(stream, side, from_client)


# -- TLS connections -------------------------------------------------------

def _handshake(data, wanted):
    """The body of the first handshake message, joined from as many TLS records as it needs."""
    message = b""
    while len(data) >= 5 and data[0] == 22 and data[1] == 3:
        size = int.from_bytes(data[3:5], "big")
        message += data[5:5 + size]
        data = data[5 + size:]
        if len(message) >= 4 and len(message) >= 4 + int.from_bytes(message[1:4], "big"):
            return message[4:4 + int.from_bytes(message[1:4], "big")] if message[0] == wanted else None
    return None


def tls_details(stream):
    """What a stream shows before encryption starts: (client hello, (version, cipher) or None), or None."""
    try:
        offered = _handshake(stream.data(True), 1)
        if offered is None:
            return None
        chosen = _handshake(stream.data(False), 2)
        return client_hello(offered), server_hello(chosen) if chosen else None
    except (IndexError, ValueError, struct.error):
        return None


# -- files over HTTP --------------------------------------------------------

@dataclass
class HttpFile:
    stream: int
    host: str
    path: str
    status: int
    kind: str
    body: bytes
    complete: bool

    @property
    def filename(self):
        """A safe name for saving. The path comes from the network, so nothing in it is trusted."""
        last = self.path.split("?")[0].rstrip("/").rsplit("/", 1)[-1]
        name = re.sub(r"[^A-Za-z0-9._-]", "_", last).lstrip(".")[-80:]
        if not name:
            name = "index.html" if "html" in self.kind else "file"
        return f"{self.stream:03d}-{name}"


def http_files(stream):
    """Match requests with responses and return the response bodies."""
    requests = [(head, None) for head, _, _ in _messages(stream.data(True), None)]
    methods = [head[0][1].decode() if head[0][1] else "" for head, _ in requests]
    files = []
    responses = (item for item in _messages(stream.data(False), methods) if item[0][0][3] != b"100")
    for i, (head, body, complete) in enumerate(responses):
        match, headers, _ = head
        if match[3] is None or not body:
            continue
        fields = {name.lower(): value for name, value in headers}
        request = requests[i][0] if i < len(requests) else None
        host = next((v for n, v in request[1] if n.lower() == "host"), "") if request else ""
        files.append(HttpFile(stream.number, host or str(stream.server.address[0]),
                              request[0][2].decode("latin-1") if request else "", int(match[3]),
                              fields.get("content-type", "").split(";")[0],
                              _decompress(body, fields.get("content-encoding", "")), complete))
    return files


def _messages(data, methods):
    """Split one direction into HTTP messages. `methods` is given for responses only."""
    pos = count = 0
    while pos < len(data):
        head = http_head(data[pos:])
        if head is None:
            return
        match, headers, size = head
        pos += size
        fields = {name.lower(): value for name, value in headers}
        status = int(match[3]) if match[3] else None
        method = methods[count] if methods and count < len(methods) else ""
        length = fields.get("content-length", "")
        complete = True
        if status and (status < 200 or status in (204, 304) or method == "HEAD"):
            body = b""
        elif "chunked" in fields.get("transfer-encoding", "").lower():
            body, pos, complete = _chunked(data, pos)
        elif length.isdigit():
            body = data[pos:pos + int(length)]
            complete = len(body) == int(length)
            pos += len(body)
        elif status:
            body, pos = data[pos:], len(data)  # no length: the body runs until the connection closes
        else:
            body = b""
        if status is None or status >= 200:
            count += 1
        yield head, body, complete


def _chunked(data, pos):
    body = bytearray()
    while True:
        end = data.find(b"\r\n", pos)
        if end < 0:
            return bytes(body), len(data), False
        try:
            size = int(data[pos:end].split(b";")[0], 16)
        except ValueError:
            return bytes(body), len(data), False
        pos = end + 2
        if size == 0:
            while pos < len(data):  # optional trailers, then an empty line
                end = data.find(b"\r\n", pos)
                if end < 0:
                    return bytes(body), len(data), True
                line, pos = data[pos:end], end + 2
                if not line:
                    break
            return bytes(body), pos, True
        body += data[pos:pos + size]
        if pos + size > len(data):
            return bytes(body), len(data), False
        pos += size + 2


def _decompress(body, encoding, limit=200 * 1024 * 1024):
    modes = {"gzip": (31,), "x-gzip": (31,), "deflate": (15, -15)}.get(encoding.lower().strip(), ())
    for mode in modes:
        try:
            # The limit stops a small body from unpacking into something that fills the memory.
            return zlib.decompressobj(mode).decompress(body, limit)
        except zlib.error:
            continue
    return body
