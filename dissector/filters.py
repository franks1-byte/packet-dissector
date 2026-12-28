"""Display filters, written like the ones in Wireshark.

    tcp.port == 443 && !(ip.addr == 10.0.0.0/8)
    dns.qry.name contains "example" or http.request.method == POST

Grammar, lowest priority first:

    or      := and (("||" | "or") and)*
    and     := not (("&&" | "and") not)*
    not     := ("!" | "not") not | "(" or ")" | test
    test    := field [operator value]
"""

import ipaddress
import re

TOKEN = re.compile(r"""\s*(?:
    (?P<text>"(?:[^"\\]|\\.)*")
  | (?P<op>==|!=|>=|<=|&&|\|\||[()<>!])
  | (?P<word>[^\s()<>=!&|"]+)
)""", re.VERBOSE)

# One name that stands for both directions.
PAIRS = {"ip.addr": ("ip.src", "ip.dst"), "ipv6.addr": ("ipv6.src", "ipv6.dst"), "eth.addr": ("eth.src", "eth.dst"),
         "tcp.port": ("tcp.srcport", "tcp.dstport"), "udp.port": ("udp.srcport", "udp.dstport"),
         "arp.addr": ("arp.src", "arp.dst")}
LAYERS = {"eth", "vlan", "arp", "ip", "ipv6", "icmp", "icmpv6", "tcp", "udp", "dns", "dhcp", "http", "tls", "data"}
COMPARE = {"==": "==", "eq": "==", "!=": "!=", "ne": "!=", ">": ">", "gt": ">", "<": "<", "lt": "<",
           ">=": ">=", "ge": ">=", "<=": "<=", "le": "<=", "contains": "contains", "matches": "matches"}


class FilterError(Exception):
    """The filter cannot be understood. The message says where."""


def compile_filter(text):
    """Return a function that takes a Packet and answers True or False."""
    tokens = _tokenize(text)
    if not tokens:
        return lambda packet: True
    parser = _Parser(tokens)
    test = parser.any_of()
    if parser.peek() is not None:
        raise FilterError(f"did not expect {parser.peek()!r}")
    return test


def _tokenize(text):
    tokens, pos = [], 0
    text = text.rstrip()
    while pos < len(text):
        match = TOKEN.match(text, pos)
        if not match:
            raise FilterError(f"cannot read the filter from {text[pos:].strip()!r}")
        tokens.append((match.lastgroup, match[match.lastgroup]))
        pos = match.end()
    return tokens


class _Parser:
    def __init__(self, tokens):
        self.tokens = tokens
        self.at = 0

    def peek(self):
        return self.tokens[self.at][1] if self.at < len(self.tokens) else None

    def take(self, *words):
        if self.at < len(self.tokens):
            kind, value = self.tokens[self.at]
            if kind != "text" and value.lower() in words:
                self.at += 1
                return value.lower()
        return None

    def any_of(self):
        tests = [self.all_of()]
        while self.take("||", "or"):
            tests.append(self.all_of())
        return tests[0] if len(tests) == 1 else lambda p: any(test(p) for test in tests)

    def all_of(self):
        tests = [self.negation()]
        while self.take("&&", "and"):
            tests.append(self.negation())
        return tests[0] if len(tests) == 1 else lambda p: all(test(p) for test in tests)

    def negation(self):
        if self.take("!", "not"):
            inner = self.negation()
            return lambda p: not inner(p)
        if self.take("("):
            inner = self.any_of()
            if not self.take(")"):
                raise FilterError("a closing ) is missing")
            return inner
        return self.test()

    def test(self):
        if self.at >= len(self.tokens):
            raise FilterError("the filter ends too early")
        kind, name = self.tokens[self.at]
        if kind != "word":
            raise FilterError(f"expected a field name, found {name!r}")
        self.at += 1
        name = name.lower()
        operator = self.take(*COMPARE)
        if operator is None:
            if name in LAYERS:
                return lambda p: p.layer(name) is not None
            _known(name)
            # A field alone: true when it is there. For yes/no fields it must also be yes.
            return lambda p: any(value is not False for value in _values(p, name))
        _known(name)
        if self.at >= len(self.tokens) or self.tokens[self.at][0] == "op":
            raise FilterError(f"{name} {operator} needs a value")
        kind, value = self.tokens[self.at]
        self.at += 1
        if kind == "text":
            value = re.sub(r"\\(.)", r"\1", value[1:-1]) if COMPARE[operator] != "matches" else value[1:-1]
        return _comparison(name, COMPARE[operator], value)


def _known(name):
    if name.split(".")[0] not in LAYERS | {"frame"}:
        raise FilterError(f"{name!r} is not a known field")


def _values(packet, name):
    if name.startswith("frame."):
        frame = packet.frame
        value = {"frame.number": frame.number, "frame.len": frame.length, "frame.time": frame.time}.get(name)
        return [] if value is None else [value]
    return [value for key in PAIRS.get(name, (name,)) for value in packet.values(key)]


def _comparison(name, operator, wanted):
    if operator == "matches":
        try:
            pattern = re.compile(wanted, re.IGNORECASE)
        except re.error as error:
            raise FilterError(f"bad pattern: {error}") from None
        return lambda p: any(pattern.search(str(value)) for value in _values(p, name))
    if operator == "contains":
        if name in ("tcp.payload", "udp.payload"):
            needle = wanted.encode()
            return lambda p: p.layer(name[:3]) is not None and needle in p.payload
        return lambda p: any(wanted.lower() in str(value).lower() for value in _values(p, name))
    if operator == "!=":
        # True only when no value is equal, so "ip.addr != x" drops both directions of a conversation.
        equal = _comparison(name, "==", wanted)
        return lambda p: bool(_values(p, name)) and not equal(p)
    return lambda p: any(_check(value, operator, wanted) for value in _values(p, name))


def _check(value, operator, wanted):
    if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        try:
            network = ipaddress.ip_network(wanted, strict=False)
        except ValueError:
            raise FilterError(f"{wanted!r} is not an IP address or network") from None
        if operator == "==":
            return value.version == network.version and value in network
        if value.version != network.version:
            return False
        wanted = network.network_address
    elif isinstance(value, bool):
        if wanted.lower() not in ("1", "0", "true", "false"):
            raise FilterError(f"{wanted!r} should be true or false")
        wanted = wanted.lower() in ("1", "true")
    elif isinstance(value, (int, float)):
        try:
            wanted = float(wanted) if "." in wanted else int(wanted, 0)
        except ValueError:
            raise FilterError(f"{wanted!r} is not a number") from None
    else:
        value, wanted = str(value).lower(), wanted.lower()
    return {"==": value == wanted, ">": value > wanted, "<": value < wanted,
            ">=": value >= wanted, "<=": value <= wanted}[operator]
