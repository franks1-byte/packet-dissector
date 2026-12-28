"""Compares this program with Scapy, and checks the parts Scapy does not have on known data."""

import contextlib
import io
import logging
import random
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dissector import application, cli  # noqa: E402
from dissector.capture import CaptureError, Frame, read_capture, write_pcap  # noqa: E402
from dissector.filters import FilterError, compile_filter  # noqa: E402
from dissector.network import checksum, dissect  # noqa: E402
from dissector.streams import HttpFile, follow_all, http_files, tls_details  # noqa: E402

logging.getLogger("scapy").setLevel(logging.CRITICAL)
try:
    from scapy import all as scapy
except ImportError:
    scapy = None
else:
    # With addresses filled in, Scapy does not go looking for a network card.
    ETHER = scapy.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    IP = scapy.IP(src="10.0.0.1", dst="10.0.0.2")

SAMPLE = ROOT / "samples" / "office.pcap"


def packets(path=SAMPLE):
    return [dissect(frame) for frame in read_capture(path)]


def tcp_packet(up, seq, data=b"", flags=0x18, time=0.0, number=1, client=5000):
    """A raw IPv4 and TCP packet built by hand, so these tests do not need Scapy."""
    a, b = bytes((10, 0, 0, 1)), bytes((10, 0, 0, 2))
    src, dst, ports = (a, b, (client, 80)) if up else (b, a, (80, client))
    head = struct.pack(">HHIIBBHHH", *ports, seq % 2**32, 0, 5 << 4, flags, 1000, 0, 0)
    pseudo = src + dst + struct.pack(">HH", 6, len(head) + len(data))
    head = head[:16] + struct.pack(">H", checksum(pseudo + head + data)) + head[18:]
    ip = struct.pack(">BBHHHBBH", 0x45, 0, 40 + len(data), 1, 0, 64, 6, 0) + src + dst
    ip = ip[:10] + struct.pack(">H", checksum(ip)) + ip[12:]
    raw = ip + head + data
    return dissect(Frame(number, time, raw, len(raw), 101))


@unittest.skipUnless(scapy, "scapy is not installed")
class AgainstScapy(unittest.TestCase):
    def same(self, packet, checks):
        raw = bytes(packet)
        parsed = type(packet)(raw)
        kind = 1 if isinstance(packet, scapy.Ether) else 101
        mine = dissect(Frame(1, 0.0, raw, len(raw), kind))
        for field, layer, name in checks:
            self.assertEqual(str(mine.values(field)[0]), str(getattr(parsed[layer], name)), f"{field} in {raw.hex()}")
        return mine

    def test_random_tcp_and_udp(self):
        rng = random.Random(5)
        for _ in range(400):
            ip4 = rng.random() < 0.6
            address = (lambda: str(scapy.RandIP())) if ip4 else (lambda: str(scapy.RandIP6()))
            layer = (scapy.IP if ip4 else scapy.IPv6)(src=address(), dst=address())
            ports = {"sport": rng.randrange(1024, 65536), "dport": rng.randrange(1024, 65536)}
            body = rng.randbytes(rng.randrange(0, 60))
            if rng.random() < 0.5:
                name, inner = "tcp", scapy.TCP(**ports, seq=rng.getrandbits(32), ack=rng.getrandbits(32),
                                               flags=rng.randrange(256), window=rng.randrange(65536),
                                               options=[("MSS", 1200), ("NOP", None), ("WScale", 4)])
                more = [("tcp.seq", scapy.TCP, "seq"), ("tcp.ack", scapy.TCP, "ack"),
                        ("tcp.window", scapy.TCP, "window"), ("tcp.checksum", scapy.TCP, "chksum")]
            else:
                name, inner = "udp", scapy.UDP(**ports)
                more = [("udp.length", scapy.UDP, "len"), ("udp.checksum", scapy.UDP, "chksum")]
            kind, prefix = (scapy.IP, "ip") if ip4 else (scapy.IPv6, "ipv6")
            frame = ETHER / layer / inner / body
            mine = self.same(frame, [(f"{prefix}.src", kind, "src"), (f"{prefix}.dst", kind, "dst"),
                                     (f"{name}.srcport", type(inner), "sport"),
                                     (f"{name}.dstport", type(inner), "dport"), *more])
            self.assertEqual(mine.payload, body)
            self.assertNotEqual(mine.values(f"{name}.checksum.ok"), [False])
            if ip4:
                self.assertEqual(mine.values("ip.checksum.ok"), [True])

    def test_vlan_and_wrong_checksum(self):
        frame = ETHER / scapy.Dot1Q(vlan=42, prio=3) / scapy.IP(src="10.0.0.1", dst="10.0.0.2", chksum=1) / scapy.UDP(chksum=5) / b"x"
        mine = self.same(frame, [("vlan.id", scapy.Dot1Q, "vlan"), ("vlan.priority", scapy.Dot1Q, "prio")])
        self.assertEqual(mine.values("ip.checksum.ok"), [False])
        self.assertEqual(mine.values("udp.checksum.ok"), [False])

    def test_dns_records(self):
        records = [("MX", scapy.DNSRRMX(rrname="a.example", preference=10, exchange="mail.a.example"),
                    "10 mail.a.example"),
                   ("TXT", scapy.DNSRR(rrname="a.example", type="TXT", rdata=[b"v=spf1 -all"]), "v=spf1 -all"),
                   ("AAAA", scapy.DNSRR(rrname="a.example", type="AAAA", rdata="2001:db8::5"), "2001:db8::5"),
                   ("CNAME", scapy.DNSRR(rrname="a.example", type="CNAME", rdata="b.example"), "b.example"),
                   ("SRV", scapy.DNSRRSRV(rrname="a.example", priority=1, weight=2, port=443, target="c.example"),
                    "1 2 443 c.example")]
        for kind, record, text in records:
            frame = IP / scapy.UDP(sport=53, dport=4000) / scapy.DNS(
                qr=1, qd=scapy.DNSQR(qname="a.example", qtype=kind), an=record)
            raw = bytes(frame)
            mine = dissect(Frame(1, 0.0, raw, len(raw), 101))
            self.assertEqual(mine.values("dns.answer"), [text])

    def test_pcapng_and_nanosecond_files(self):
        frames = [ETHER / IP / scapy.UDP() / (b"x" * i) for i in range(1, 6)]
        for i, frame in enumerate(frames):
            frame.time = 1_700_000_000 + i / 8
        with tempfile.TemporaryDirectory() as folder:
            path = f"{folder}/x"
            for write in (lambda: scapy.wrpcapng(path, frames), lambda: scapy.wrpcap(path, frames, nano=True),
                          lambda: scapy.wrpcap(path, frames, endianness=">")):
                write()
                got = list(read_capture(path))
                self.assertEqual([f.data for f in got], [bytes(f) for f in frames])
                self.assertAlmostEqual(got[3].time, 1_700_000_000.375, places=5)


class Sample(unittest.TestCase):
    def run_cli(self, *args, code=0):
        text, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(text), contextlib.redirect_stderr(errors):
            self.assertEqual(cli.main(list(args)), code, errors.getvalue())
        return text.getvalue() + errors.getvalue()

    def test_files_survive_reordering_resending_and_sequence_wrap(self):
        web = follow_all(packets())[0]
        self.assertGreater(web.repeated, 0)
        self.assertEqual(web.missing, 0)
        page, flag = http_files(web)
        self.assertTrue(page.body.startswith(b"<!doctype html>"))  # it was chunked and gzipped
        self.assertTrue(flag.body.startswith(b"\x89PNG") and flag.body.endswith(b"IEND\xaeB`\x82"))
        self.assertTrue(page.complete and flag.complete)

    def test_a_client_hello_split_over_two_packets(self):
        hello, chosen = tls_details(follow_all(packets())[1])
        self.assertEqual(hello["name"], "portal.example")
        self.assertEqual(hello["alpn"], ["h2", "http/1.1"])
        self.assertEqual(chosen, (0x0304, 0x1301))
        self.assertEqual(len(hello["ja3"]), 32)

    def test_a_lost_packet_is_reported(self):
        some = [p for p in packets() if p.frame.number != 30]
        web = follow_all(some)[0]
        self.assertEqual(web.missing, 1400)
        self.assertFalse(http_files(web)[1].complete)

    def test_commands(self):
        path = str(SAMPLE)
        self.assertIn("Client hello for portal.example", self.run_cli("list", path))
        self.assertIn("TLS_AES_128_GCM_SHA256", self.run_cli("tls", path))
        self.assertIn("reception-pc", self.run_cli("names", path))
        self.assertIn("tcp.options.mss", self.run_cli("show", path, "15"))
        self.assertIn("eth / arp", self.run_cli("stats", path))
        self.assertIn("GET /flag.png", self.run_cli("follow", path, "0"))
        self.assertIn("there is no packet 999", self.run_cli("show", path, "999", code=1))
        self.assertIn("is not a known field", self.run_cli("list", path, "-f", "foo.bar == 1", code=1))
        with tempfile.TemporaryDirectory() as folder:
            self.assertIn("saved as 000-flag.png", self.run_cli("files", path, "--save", folder))
            copy = f"{folder}/dns.pcap"
            self.assertIn("Wrote 6 packets", self.run_cli("save", path, copy, "-f", "dns"))
            self.assertEqual({p.protocol for p in packets(copy)}, {"DNS"})

    def test_damaged_packets_never_crash(self):
        rng = random.Random(11)
        frames = list(read_capture(SAMPLE))
        for _ in range(6000):
            frame = rng.choice(frames)
            data = bytearray(frame.data[:rng.randrange(1, len(frame.data) + 1)])
            for _ in range(rng.randrange(0, 6)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            for kind in (frame.link_type, 101, 113, 0):
                dissect(Frame(1, 0.0, bytes(data), frame.length, kind))


class Streams(unittest.TestCase):
    def test_any_order_gives_the_same_data(self):
        rng = random.Random(3)
        for _ in range(200):
            data = rng.randbytes(rng.randrange(1, 400))
            start = rng.choice((1000, 2**32 - rng.randrange(1, 300)))
            pieces, at = [], 0
            while at < len(data):
                size = rng.randrange(1, 60)
                pieces.append((at, data[at:at + size]))
                at += size
            for _ in range(rng.randrange(0, 5)):  # resent pieces that do not line up with the first ones
                a = rng.randrange(len(data))
                pieces.append((a, data[a:a + rng.randrange(1, 80)]))
            rng.shuffle(pieces)
            stream = [tcp_packet(False, start - 1, flags=0x12)]
            stream += [tcp_packet(False, start + at, piece) for at, piece in pieces]
            result = follow_all(stream)[0]
            self.assertEqual(result.data(False), data)
            self.assertEqual(result.missing, 0)

    def test_a_port_used_twice_gives_two_streams(self):
        one = [tcp_packet(True, 1, flags=2), tcp_packet(True, 2, b"first"), tcp_packet(True, 7, flags=0x11),
               tcp_packet(False, 1, flags=0x11)]
        two = [tcp_packet(True, 900, flags=2), tcp_packet(True, 901, b"second")]
        self.assertEqual([s.data(True) for s in follow_all(one + two)], [b"first", b"second"])

    def test_names_for_saved_files_are_safe(self):
        def name(path):
            return HttpFile(4, "", path, 200, "text/html", b"", True).filename

        self.assertEqual(name("/a/../../etc/passwd"), "004-passwd")
        self.assertEqual(name("/x/..%2f..%2fevil.exe?q=1"), "004-_2f.._2fevil.exe")
        self.assertEqual(name("/.."), "004-index.html")
        self.assertNotIn("\\", name("/..\\..\\boot.ini"))


class Filters(unittest.TestCase):
    def numbers(self, text):
        test = compile_filter(text)
        return [p.frame.number for p in packets() if test(p)]

    def test_filters(self):
        everything = self.numbers("")
        self.assertEqual(len(everything), 56)
        self.assertEqual(self.numbers("arp"), [5, 6])
        self.assertEqual(self.numbers("frame.number <= 2"), [1, 2])
        self.assertEqual(self.numbers("tcp.flags.syn && !tcp.flags.ack"), [15, 43])
        self.assertEqual(self.numbers("tcp.flags.syn == 1 and not tcp.flags.ack == 1"), [15, 43])
        self.assertEqual(self.numbers('dns.qry.name contains "PRINTER"'), [53, 54])
        self.assertEqual(self.numbers('tls.sni matches "^portal\\."'), [46])
        self.assertEqual(self.numbers("dns.a == 203.0.113.0/24"), [14, 42])
        self.assertEqual(self.numbers("http.request.method == GET or http.response.code == 404"), [18, 21])
        self.assertEqual(self.numbers('tcp.payload contains "IEND"'), [36])
        both = self.numbers("ip.addr == 203.0.113.80")
        self.assertEqual(both, self.numbers("ip.src == 203.0.113.80 || ip.dst == 203.0.113.80"))
        self.assertFalse(set(both) & set(self.numbers("ip.addr != 203.0.113.80")))
        # "and" binds tighter than "or"
        self.assertEqual(self.numbers("arp or icmp and tcp"), [5, 6])
        self.assertEqual(self.numbers("(arp or icmp) and tcp"), [])

    def test_mistakes_are_explained(self):
        for text in ("tcp.port ==", "(arp", "arp)", "nothing", "tcp.port == http", "ip.src == 1.2.3", "&& arp",
                     'dns.qry.name matches "("', "arp arp"):
            with self.assertRaises(FilterError, msg=text):
                self.numbers(text)


class Details(unittest.TestCase):
    def test_dns_compression_loops_are_refused(self):
        for name in (b"\xc0\x0c", b"\x01a\xc0\x0c", b"\xc0\x0e\xc0\x0c"):
            with self.assertRaises(ValueError):
                application.dns_name(b"\0" * 12 + name, 12)

    def test_ja3_matches_the_published_example(self):
        # From the README of the original JA3 project.
        ciphers = [47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4]
        self.assertEqual(application.ja3(769, ciphers, [0, 10, 11], [23, 24, 25], [0]),
                         "ada70206e40642a3e4461f35503241d5")
        self.assertEqual(application.ja3(769, [0x3A3A, *ciphers], [0, 10, 11, 0xFAFA], [0x0A0A, 23, 24, 25], [0]),
                         "ada70206e40642a3e4461f35503241d5")

    def test_bad_files(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "x.pcap"
            path.write_bytes(b"hello world, not a capture")
            with self.assertRaises(CaptureError):
                list(read_capture(path))
            path.write_bytes(SAMPLE.read_bytes()[:5000])  # stopped in the middle of a packet
            self.assertGreater(len(list(read_capture(path))), 10)

    def test_write_then_read(self):
        frames = list(read_capture(SAMPLE))
        with tempfile.TemporaryDirectory() as folder:
            write_pcap(f"{folder}/x", frames)
            again = list(read_capture(f"{folder}/x"))
        self.assertEqual([(f.data, f.length) for f in again], [(f.data, f.length) for f in frames])
        self.assertAlmostEqual(again[20].time, frames[20].time, places=5)


if __name__ == "__main__":
    unittest.main()
