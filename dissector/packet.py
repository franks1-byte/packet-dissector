"""The result of dissecting a frame: a list of layers, each with named fields."""

from dataclasses import dataclass, field


@dataclass
class Layer:
    name: str
    title: str
    start: int
    end: int
    fields: list = field(default_factory=list)  # (filter name, label, value, text or None)

    def add(self, name, label, value, text=None):
        self.fields.append((name, label, value, text))

    def get(self, name):
        for key, _, value, _ in self.fields:
            if key == name:
                return value
        return None


@dataclass
class Packet:
    frame: object
    layers: list
    note: str = ""  # one line for the packet list
    payload: bytes = b""  # what the last transport layer carried

    def layer(self, name):
        for layer in self.layers:
            if layer.name == name:
                return layer
        return None

    def values(self, name):
        """All values of a field. A tunnel or an ICMP error can hold two IP headers, so this is a list."""
        return [value for layer in self.layers for key, _, value, _ in layer.fields if key == name]

    @property
    def protocol(self):
        named = [layer.name for layer in self.layers if layer.name != "data"]
        if "icmp" in named:
            return "ICMP"  # what follows is only a quote from the packet that failed
        return named[-1].upper() if named else "?"

    @property
    def source(self):
        return self._address("src")

    @property
    def destination(self):
        return self._address("dst")

    def _address(self, end):
        for name in ("ip", "ipv6", "arp", "eth"):
            layer = self.layer(name)
            if layer:
                return str(layer.get(f"{name}.{end}") or "")
        return ""
