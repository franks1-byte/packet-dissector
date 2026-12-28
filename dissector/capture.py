"""Capture files: reading .pcap and .pcapng, writing .pcap."""

import struct
from dataclasses import dataclass


class CaptureError(Exception):
    """The file is not a capture this program can read."""


@dataclass
class Frame:
    number: int
    time: float  # seconds since 1970
    data: bytes
    length: int  # size on the wire, larger than len(data) when the capture cut packets short
    link_type: int


def read_capture(path):
    """Yield a Frame for each packet. The format is taken from the content, not the file name."""
    with open(path, "rb") as handle:
        magic = handle.read(4)
        handle.seek(0)
        if magic == b"\x0a\x0d\x0d\x0a":
            yield from _read_pcapng(handle)
        else:
            yield from _read_pcap(handle, magic)


def _read_pcap(handle, magic):
    # The magic number tells both the byte order and the unit of the fraction part of each time.
    formats = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
               b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
    if magic not in formats:
        raise CaptureError("this is not a pcap or pcapng file")
    order, unit = formats[magic]
    header = handle.read(24)
    if len(header) < 24:
        raise CaptureError("the file header is cut short")
    link_type = struct.unpack(order + "I", header[20:24])[0] & 0x0FFFFFFF
    number = 0
    while len(head := handle.read(16)) == 16:
        seconds, fraction, size, length = struct.unpack(order + "4I", head)
        if size > 256 * 1024 * 1024:
            raise CaptureError(f"packet {number + 1} claims {size} bytes, the file is damaged")
        data = handle.read(size)
        if len(data) < size:
            return  # the program that wrote this was stopped in the middle of a packet
        number += 1
        yield Frame(number, seconds + fraction * unit, data, length, link_type)


def _read_pcapng(handle):
    order, interfaces, number = "<", [], 0
    while len(head := handle.read(8)) == 8:
        if head[:4] == b"\x0a\x0d\x0d\x0a":
            # Each section may use its own byte order, given by the word after the length.
            order = "<" if handle.read(4) == b"\x4d\x3c\x2b\x1a" else ">"
            handle.seek(-4, 1)
            interfaces = []
        kind, size = struct.unpack(order + "2I", head)
        if size < 12 or size % 4 or size > 256 * 1024 * 1024:
            raise CaptureError("a block has an impossible size, the file is damaged")
        body = handle.read(size - 12)
        if len(body) < size - 12 or len(handle.read(4)) < 4:
            return
        if kind == 1:  # interface description
            link_type, _, _ = struct.unpack(order + "HHI", body[:8])
            interfaces.append((link_type, *_time_options(body[8:], order)))
        elif kind == 6:  # enhanced packet
            interface, high, low, size, length = struct.unpack(order + "5I", body[:20])
            if interface >= len(interfaces):
                raise CaptureError("a packet belongs to an interface that was never described")
            link_type, unit, shift = interfaces[interface]
            number += 1
            time = ((high << 32) | low) * unit + shift
            yield Frame(number, time, body[20:20 + size], length, link_type)
        elif kind == 3 and interfaces:  # simple packet, which has no time
            length = struct.unpack(order + "I", body[:4])[0]
            number += 1
            yield Frame(number, 0.0, body[4:4 + length], length, interfaces[0][0])


def _time_options(data, order):
    """Seconds per clock tick, and an offset to add. The default tick is one microsecond."""
    unit, shift, pos = 1e-6, 0, 0
    while pos + 4 <= len(data):
        code, size = struct.unpack(order + "HH", data[pos:pos + 4])
        value = data[pos + 4:pos + 4 + size]
        if code == 0:
            break
        if code == 9 and size == 1:  # high bit chooses a power of 2 instead of 10
            unit = 2.0 ** -(value[0] & 0x7F) if value[0] & 0x80 else 10.0 ** -value[0]
        elif code == 14 and size == 8:
            shift = struct.unpack(order + "q", value)[0]
        pos += 4 + size + (-size % 4)
    return unit, shift


def write_pcap(path, frames):
    """Write frames to a classic pcap file. All of them must have the same link type."""
    frames = list(frames)
    kinds = {frame.link_type for frame in frames}
    if len(kinds) > 1:
        raise CaptureError("a pcap file can hold only one kind of network")
    with open(path, "wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, kinds.pop() if kinds else 1))
        for frame in frames:
            micros = round(frame.time * 1_000_000)
            handle.write(struct.pack("<4I", micros // 1_000_000, micros % 1_000_000, len(frame.data), frame.length))
            handle.write(frame.data)
    return len(frames)
