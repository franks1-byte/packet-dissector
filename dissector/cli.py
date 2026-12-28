"""Command line entry point: python -m dissector <command> <file>"""

import argparse
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from .application import TLS_CIPHERS, TLS_VERSIONS
from .capture import CaptureError, read_capture, write_pcap
from .filters import FilterError, compile_filter
from .network import dissect
from .streams import address_text, endpoints, follow_all, http_files, tls_details


def out(text=""):
    # Text from packets may hold terminal control codes. Never pass those on.
    sys.stdout.write("".join(c if c.isprintable() or c in "\n\t" else "." for c in text) + "\n")


def load(args):
    test = compile_filter(getattr(args, "filter", None) or "")
    for frame in read_capture(args.file):
        packet = dissect(frame)
        if test(packet):
            yield packet


def table(rows, right=()):
    rows = [[str(cell) for cell in row] for row in rows]
    widths = [max(map(len, column)) for column in zip(*rows, strict=True)]
    for row in rows:
        cells = (c.rjust(w) if i in right else c.ljust(w) for i, (c, w) in enumerate(zip(row, widths, strict=True)))
        out("  ".join(cells).rstrip())


def size_text(count):
    for unit in ("B", "KB", "MB"):
        if count < 1000:
            return f"{count:.0f} {unit}" if unit == "B" else f"{count:.1f} {unit}"
        count /= 1000
    return f"{count:.1f} GB"


def cmd_list(args):
    first, shown = None, 0
    out(f"{'No.':>6} {'Time':>11}  {'Source':<22} {'Destination':<22} {'Protocol':<8} {'Size':>5}  Info")
    for packet in load(args):
        first = packet.frame.time if first is None else first
        if args.count is not None and shown >= args.count:
            break
        shown += 1
        out(f"{packet.frame.number:>6} {packet.frame.time - first:>11.6f}  {packet.source:<22} "
            f"{packet.destination:<22} {packet.protocol:<8} {packet.frame.length:>5}  {packet.note[:args.width]}")


def cmd_show(args):
    for frame in read_capture(args.file):
        if frame.number == args.number:
            break
    else:
        raise CaptureError(f"there is no packet {args.number} in this file")
    packet = dissect(frame)
    when = datetime.fromtimestamp(frame.time, timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f UTC")
    cut = f", {len(frame.data)} captured" if len(frame.data) < frame.length else ""
    out(f"Packet {frame.number}, {frame.length} bytes{cut}, {when}")
    for layer in packet.layers:
        out(f"\n{layer.title} (bytes {layer.start} to {layer.end - 1})")
        for name, label, value, text in layer.fields:
            shown = text or ({True: "yes", False: "no"}[value] if isinstance(value, bool) else value)
            out(f"  {label + ':':<26} {str(shown)[:200]:<44} {name}")
    out()
    for at in range(0, len(frame.data), 16):
        row = frame.data[at:at + 16]
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        out(f"{at:04x}  {row[:8].hex(' '):<23}  {row[8:].hex(' '):<23}  {text}")


def cmd_stats(args):
    protocols, sizes, talks = Counter(), Counter(), defaultdict(lambda: [0, 0, 0, 0])
    count = total = 0
    start, end = float("inf"), float("-inf")
    for packet in load(args):
        count += 1
        total += packet.frame.length
        start, end = min(start, packet.frame.time), max(end, packet.frame.time)
        path = " / ".join(layer.name for layer in packet.layers if layer.name != "data")
        protocols[path] += 1
        sizes[path] += packet.frame.length
        ends = endpoints(packet)
        if ends:
            kind = "TCP" if packet.layer("tcp") else "UDP"
            back = (kind, ends[1], ends[0]) in talks
            row = talks[(kind, ends[1], ends[0]) if back else (kind, *ends)]
            row[2 if back else 0] += 1
            row[3 if back else 1] += packet.frame.length
    if not count:
        out("No packets match.")
        return
    out(f"{count} packets, {size_text(total)}, over {end - start:.3f} seconds\n")
    table([("Protocols", "Packets", "Size"),
           *((path, n, size_text(sizes[path])) for path, n in protocols.most_common())], right=(1, 2))
    if talks:
        out()
        busiest = sorted(talks.items(), key=lambda item: -(item[1][1] + item[1][3]))[:args.top]
        table([("Conversations", "", "", "Sent", "", "Received", ""),
               *((kind, address_text(a), address_text(b), f"{row[0]} pkts", size_text(row[1]), f"{row[2]} pkts",
                  size_text(row[3])) for (kind, a, b), row in busiest)], right=(3, 4, 5, 6))


def cmd_streams(args):
    rows = [("No.", "Connection", "Packets", "Client sent", "Server sent", "Lost", "Resent")]
    for s in follow_all(load(args)):
        rows.append((s.number, s.name, s.packets, size_text(len(s.data(True))), size_text(len(s.data(False))),
                     size_text(s.missing), size_text(s.repeated)))
    table(rows, right=(0, 2, 3, 4, 5, 6))


def pick_stream(args):
    streams = follow_all(load(args))
    if not 0 <= args.stream < len(streams):
        raise CaptureError(f"there are {len(streams)} streams, numbered from 0")
    return streams[args.stream]


def cmd_follow(args):
    stream = pick_stream(args)
    if args.raw:
        sys.stdout.buffer.write(stream.data(args.raw == "client"))
        return
    out(f"Stream {stream.number}: {stream.name}")
    if stream.missing:
        out(f"{stream.missing} bytes are missing from the capture.")
    previous = None
    for from_client, data in stream.chunks:
        if from_client != previous:
            out(f"\n--- {'client' if from_client else 'server'} ---")
            previous = from_client
        out(data.decode("latin-1").replace("\r\n", "\n"))


def cmd_files(args):
    found = [item for stream in follow_all(load(args)) for item in http_files(stream)]
    if not found:
        out("No files were sent over plain HTTP. Traffic over TLS is encrypted and cannot be read.")
        return
    folder = Path(args.save) if args.save else None
    if folder:
        folder.mkdir(parents=True, exist_ok=True)
    rows, used = [("Stream", "Host", "Path", "Status", "Type", "Size", "")], Counter()
    for item in found:
        state = "" if item.complete else "incomplete"
        if folder:
            name = item.filename
            used[name] += 1
            target = folder / (name if used[name] == 1 else f"{used[name]}-{name}")
            target.write_bytes(item.body)
            state = f"saved as {target.name} {state}".strip()
        rows.append((item.stream, item.host, item.path[:60], item.status, item.kind, size_text(len(item.body)), state))
    table(rows, right=(0, 5))


def cmd_names(args):
    """Every name the capture reveals: DNS questions, TLS server names and HTTP hosts."""
    seen = {}
    fields = (("DNS", "dns.qry.name"), ("TLS", "tls.sni"), ("HTTP", "http.host"), ("DHCP", "dhcp.hostname"))
    for packet in load(args):
        for source, field in fields:
            for value in packet.values(field):
                asker = packet.destination if packet.values("dns.response") == [True] else packet.source
                row = seen.setdefault((source, value, asker), [packet.frame.number, 0])
                row[1] += 1
    table([("Seen in", "Name", "Asked by", "First packet", "Times"),
           *((source, name, asker, row[0], row[1]) for (source, name, asker), row in seen.items())], right=(3, 4))


def cmd_tls(args):
    """TLS connections. The content is encrypted, but the first message of each side is not."""
    rows = [("Stream", "Server", "Name", "Version", "Cipher", "JA3")]
    for stream in follow_all(load(args)):
        details = tls_details(stream)
        if details:
            hello, chosen = details
            version, cipher = chosen or (None, None)
            rows.append((stream.number, address_text(stream.server.address), hello["name"] or "",
                         TLS_VERSIONS.get(version, "no answer"),
                         TLS_CIPHERS.get(cipher, f"0x{cipher:04x}" if cipher else ""), hello["ja3"]))
    table(rows, right=(0,))


def cmd_save(args):
    count = write_pcap(args.output, (packet.frame for packet in load(args)))
    out(f"Wrote {count} packets to {args.output}")


def build_parser():
    parser = argparse.ArgumentParser(prog="dissector", description="Reads .pcap and .pcapng captures.")
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name, run, summary, filtered=True):
        sub = commands.add_parser(name, help=summary, description=summary)
        sub.add_argument("file")
        if filtered:
            sub.add_argument("-f", "--filter", help='such as "tcp.port == 80 && ip.src == 10.0.0.5"')
        sub.set_defaults(run=run)
        return sub

    sub = command("list", cmd_list, "one line per packet")
    sub.add_argument("-n", dest="count", type=int, help="stop after this many")
    sub.add_argument("--width", type=int, default=100, help="longest info text")
    command("show", cmd_show, "every field of one packet", False).add_argument("number", type=int)
    command("stats", cmd_stats, "protocols and conversations").add_argument("--top", type=int, default=15)
    command("streams", cmd_streams, "list TCP connections")
    sub = command("follow", cmd_follow, "print the data of one TCP connection")
    sub.add_argument("stream", type=int)
    sub.add_argument("--raw", choices=("client", "server"), help="write one side unchanged, for saving to a file")
    command("files", cmd_files, "files sent over HTTP").add_argument("--save", metavar="FOLDER")
    command("tls", cmd_tls, "TLS connections: server name, version, cipher and client fingerprint")
    command("names", cmd_names, "host names from DNS, TLS, HTTP and DHCP")
    command("save", cmd_save, "write matching packets to a new pcap").add_argument("output")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        args.run(args)
    except BrokenPipeError:
        sys.stderr.close()  # the reader, such as `head`, has seen enough
    except (CaptureError, FilterError, OSError) as error:
        sys.stderr.write(f"dissector: {error}\n")
        return 1
    return 0
