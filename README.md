# packet-dissector

A small Wireshark for the terminal, in plain Python with no dependencies. It opens `.pcap` and `.pcapng`
files, decodes each packet, puts TCP streams back together, and pulls out files that were sent over HTTP.

```console
$ python -m dissector list samples/office.pcap -f "tls || http"
   No.        Time  Source                 Destination            Protocol  Size  Info
    18    0.000000  192.168.10.24          203.0.113.80           HTTP       120  GET /
    19    0.001000  203.0.113.80           192.168.10.24          HTTP       274  200 OK
    21    0.009000  192.168.10.24          203.0.113.80           HTTP       128  GET /flag.png
    22    0.010000  203.0.113.80           192.168.10.24          HTTP      1454  200 OK
    27    0.015000  203.0.113.80           192.168.10.24          HTTP      1454  200 OK
    46    0.063999  192.168.10.24          203.0.113.44           TLS       1454  Client hello for portal.example, continues in the next packet
    48    0.068998  203.0.113.44           192.168.10.24          TLS       1092  Server hello, TLS 1.3, Change cipher spec, Application data
```

Packet 27 is packet 22 sent a second time, which the stream view sorts out.

It only reads capture files. It does not capture traffic, and it cannot decrypt anything.

## Run it

Needs Python 3.10 or newer.

```console
$ git clone https://github.com/franks1-byte/packet-dissector
$ cd packet-dissector
$ python -m dissector stats samples/office.pcap
$ pip install .              # optional, adds a `dissector` command
```

| Command | What it prints |
| --- | --- |
| `list FILE` | One line per packet |
| `show FILE NUMBER` | Every field of one packet, with its filter name, and the bytes |
| `stats FILE` | Protocols and the busiest conversations |
| `streams FILE` | TCP connections, with bytes lost and sent twice |
| `follow FILE STREAM` | The conversation inside one TCP connection |
| `files FILE --save FOLDER` | Files sent over HTTP, unzipped and saved |
| `tls FILE` | Server name, version, cipher and JA3 fingerprint of each TLS connection |
| `names FILE` | Host names seen in DNS, TLS, HTTP and DHCP, and who asked |
| `save FILE OUTPUT` | A new pcap with only the matching packets |

## Filters

Most commands take `-f`. The language follows Wireshark's display filters:

```
tcp.port == 443 && !(ip.addr == 10.0.0.0/8)
dns.qry.name contains "example" or http.request.method == POST
tls.sni matches "^portal\."
tcp.flags.syn && !tcp.flags.ack
```

`show` prints the name of every field you can use.

## Protocols

Ethernet, VLAN, Linux cooked and loopback captures, ARP, IPv4, IPv6 with extension headers, ICMP, ICMPv6,
TCP, UDP, DNS, DHCP, HTTP/1, and the unencrypted start of TLS.

## How TCP reassembly works

Packets arrive late, twice, or not at all, and one HTTP response can be spread over hundreds of them.
`streams.py` keeps the next expected sequence number for each direction:

- data that starts there is delivered
- data further ahead waits until the hole is filled
- data already seen is counted as resent, and only the new part of an overlap is kept
- at the end of the capture, holes that never filled are counted and skipped

Sequence numbers are 32 bits and wrap to 0, so they are first converted to numbers that keep growing. The
sample capture wraps in the middle of a page on purpose.

## The sample

`samples/office.pcap` is made by `tools/make_sample.py`, not recorded. All addresses are from ranges reserved
for private use or documentation. It holds DHCP, ARP, ping, DNS with one failed lookup, a web page with a
picture that arrives out of order, and a TLS handshake that is too large for one packet.

## How it is checked

```console
$ pip install scapy          # only the tests use it
$ python -m unittest discover -s tests -v
```

- 400 random IPv4 and IPv6 packets are built with Scapy, and both programs must read the same fields
- 200 random streams are cut up, shuffled and partly resent, and must come back byte for byte
- 24,000 damaged packets must not cause a crash
- the JA3 hash must match the example published by the authors of JA3

## Good to know

Captures are untrusted input. Names of saved files are cleaned, compressed bodies have a size limit, control
characters are never printed to the terminal, and DNS names that point at themselves are refused. Only open
captures of networks you are allowed to monitor.

Not supported: HTTP/2, QUIC, Wi-Fi frames, and joining IP fragments.

MIT license.
