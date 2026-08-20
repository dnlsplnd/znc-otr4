"""OTRv4 wire types, message framing, fragmentation and plaintext markers."""

import base64
import os
import re
import struct
import time

from . import crypto, ed448

PROTOCOL_VERSION = 0x0004

MSG_IDENTITY = 0x35
MSG_AUTH_R = 0x36
MSG_AUTH_I = 0x37
MSG_DATA = 0x03

FLAG_NONE = 0x00
FLAG_IGNORE_UNREADABLE = 0x01

# TLV record types
TLV_PADDING = 0
TLV_DISCONNECTED = 1
TLV_SMP1 = 2
TLV_SMP2 = 3
TLV_SMP3 = 4
TLV_SMP4 = 5
TLV_SMP_ABORT = 6
TLV_EXTRA_SYMKEY = 7

MIN_INSTANCE_TAG = 0x00000100

ENCODED_PREFIX = "?OTR:"
FRAGMENT_PREFIX = "?OTR|"
ERROR_PREFIX = "?OTR Error:"

WHITESPACE_BASE = " \t  \t\t\t\t \t \t \t  "
WHITESPACE_V4 = "  \t\t  \t "
WHITESPACE_V3 = "  \t\t  \t\t"

QUERY_RE = re.compile(r"\?OTRv([0-9a-zA-Z]*)\?")


class ProtocolError(ValueError):
    """Raised when a received message cannot be parsed or fails validation."""


# --- Serialization ----------------------------------------------------------


class Writer:
    """Builds an OTRv4 byte string from the spec's data types."""

    def __init__(self):
        self._parts = []

    def byte(self, value):
        self._parts.append(bytes([value & 0xFF]))
        return self

    def short(self, value):
        self._parts.append(struct.pack(">H", value & 0xFFFF))
        return self

    def int(self, value):
        self._parts.append(struct.pack(">I", value & 0xFFFFFFFF))
        return self

    def long(self, value):
        self._parts.append(struct.pack(">q", value))
        return self

    def raw(self, data):
        self._parts.append(bytes(data))
        return self

    def data(self, payload):
        payload = bytes(payload)
        self._parts.append(struct.pack(">I", len(payload)))
        self._parts.append(payload)
        return self

    def mpi(self, value):
        payload = crypto.dh_to_bytes(value) if value else b""
        self._parts.append(struct.pack(">I", len(payload)))
        self._parts.append(payload)
        return self

    def point(self, point):
        self._parts.append(point.encode())
        return self

    def scalar(self, value):
        self._parts.append(ed448.encode_scalar(value))
        return self

    def bytes(self):
        return b"".join(self._parts)


class Reader:
    """Parses an OTRv4 byte string, raising ProtocolError on truncation."""

    def __init__(self, data):
        self._data = bytes(data)
        self._pos = 0

    def _take(self, count):
        if count < 0 or self._pos + count > len(self._data):
            raise ProtocolError("message truncated")
        chunk = self._data[self._pos:self._pos + count]
        self._pos += count
        return chunk

    def byte(self):
        return self._take(1)[0]

    def short(self):
        return struct.unpack(">H", self._take(2))[0]

    def int(self):
        return struct.unpack(">I", self._take(4))[0]

    def long(self):
        return struct.unpack(">q", self._take(8))[0]

    def raw(self, count):
        return self._take(count)

    def data(self):
        return self._take(self.int())

    def mpi(self):
        payload = self._take(self.int())
        return int.from_bytes(payload, "big") if payload else 0

    def point(self):
        try:
            return ed448.decode_valid_point(self._take(ed448.POINT_BYTES))
        except ed448.InvalidPoint as exc:
            raise ProtocolError("invalid point: %s" % exc)

    def scalar(self):
        return ed448.decode_scalar(self._take(ed448.SCALAR_BYTES))

    def tell(self):
        """The current read offset."""
        return self._pos

    def slice_from(self, start):
        """The bytes consumed between `start` and the current position."""
        return self._data[start:self._pos]

    def remaining(self):
        return self._data[self._pos:]

    def at_end(self):
        return self._pos >= len(self._data)


# --- TLVs -------------------------------------------------------------------


def encode_tlvs(tlvs):
    writer = Writer()
    for tlv_type, value in tlvs:
        writer.short(tlv_type).short(len(value)).raw(value)
    return writer.bytes()


def decode_tlvs(data):
    """Decode TLV records, stopping at the first corrupt one (per the spec)."""
    tlvs = []
    reader = Reader(data)
    while not reader.at_end():
        try:
            tlv_type = reader.short()
            length = reader.short()
            value = reader.raw(length)
        except ProtocolError:
            break
        tlvs.append((tlv_type, value))
    return tlvs


# --- Message framing --------------------------------------------------------


def encode_message(payload):
    """Wrap a binary OTRv4 message as "?OTR:" + base64 + "."."""
    return ENCODED_PREFIX + base64.b64encode(payload).decode("ascii") + "."


def decode_message(text):
    """Unwrap an "?OTR:...." message body into bytes."""
    body = text.strip()
    if not body.startswith(ENCODED_PREFIX):
        raise ProtocolError("not an encoded OTR message")
    body = body[len(ENCODED_PREFIX):]
    if body.endswith("."):
        body = body[:-1]
    try:
        return base64.b64decode(body, validate=True)
    except (ValueError, TypeError) as exc:
        raise ProtocolError("bad base64: %s" % exc)


def message_header(msg_type, sender_tag, receiver_tag):
    return (
        Writer()
        .short(PROTOCOL_VERSION)
        .byte(msg_type)
        .int(sender_tag)
        .int(receiver_tag)
        .bytes()
    )


def peek_header(payload):
    """Return (version, type, sender_tag, receiver_tag) without full parsing."""
    reader = Reader(payload)
    return reader.short(), reader.byte(), reader.int(), reader.int()


def generate_instance_tag():
    """A random instance tag at or above the minimum valid value."""
    while True:
        tag = int.from_bytes(os.urandom(4), "big")
        if tag >= MIN_INSTANCE_TAG:
            return tag


# --- Query messages and whitespace tags -------------------------------------


def query_message(versions="4"):
    return "?OTRv%s?" % versions


def parse_query(text):
    """Return the set of OTR versions offered by a query message, if any."""
    match = QUERY_RE.search(text)
    if not match:
        return set()
    return {char for char in match.group(1) if char in "34"}


def whitespace_tag(versions=("4",)):
    tag = WHITESPACE_BASE
    for version in versions:
        tag += WHITESPACE_V4 if version == "4" else WHITESPACE_V3
    return tag


def find_whitespace_tag(text):
    """Return (versions, cleaned_text) if a whitespace tag is present."""
    index = text.find(WHITESPACE_BASE)
    if index < 0:
        return set(), text
    rest = text[index + len(WHITESPACE_BASE):]
    versions = set()
    consumed = 0
    while len(rest) - consumed >= 8:
        chunk = rest[consumed:consumed + 8]
        if chunk == WHITESPACE_V4:
            versions.add("4")
        elif chunk == WHITESPACE_V3:
            versions.add("3")
        else:
            break
        consumed += 8
    cleaned = text[:index] + rest[consumed:]
    return versions, cleaned


# --- Fragmentation ----------------------------------------------------------

FRAGMENT_RE = re.compile(
    r"^\?OTR\|([0-9a-fA-F]+)\|([0-9a-fA-F]+)\|([0-9a-fA-F]+),(\d{1,5}),(\d{1,5}),(.*),$"
)

# Fragment overhead: "?OTR|" + 3 hex fields + separators + two 5-digit counters.
FRAGMENT_OVERHEAD = 45


def fragment(text, sender_tag, receiver_tag, max_size):
    """Split an encoded message into OTRv4 fragments.

    Returns a list with the original message unchanged when it already fits.
    """
    if max_size <= 0 or len(text) <= max_size:
        return [text]

    piece_size = max_size - FRAGMENT_OVERHEAD
    if piece_size < 1:
        raise ValueError("max_size too small to fragment")

    pieces = [text[i:i + piece_size] for i in range(0, len(text), piece_size)]
    total = len(pieces)
    if total > 65535:
        raise ValueError("message too large to fragment")

    identifier = int.from_bytes(os.urandom(4), "big")
    return [
        "?OTR|%08x|%08x|%08x,%05d,%05d,%s," % (
            identifier, sender_tag, receiver_tag, index, total, piece
        )
        for index, piece in enumerate(pieces, start=1)
    ]


class FragmentAssembler:
    """Reassembles incoming OTRv4 fragments, keyed by fragment identifier."""

    def __init__(self, timeout=120, max_buffers=16):
        self._buffers = {}
        self._timeout = timeout
        self._max_buffers = max_buffers

    def _expire(self):
        now = time.time()
        stale = [
            key for key, buf in self._buffers.items()
            if now - buf["created"] > self._timeout
        ]
        for key in stale:
            del self._buffers[key]
        while len(self._buffers) > self._max_buffers:
            oldest = min(self._buffers, key=lambda k: self._buffers[k]["created"])
            del self._buffers[oldest]

    def receive(self, text, our_tag):
        """Feed one fragment.

        Returns the reassembled message when complete, otherwise None. Raises
        ProtocolError if the fragment is malformed or not addressed to us.
        """
        match = FRAGMENT_RE.match(text.strip())
        if not match:
            raise ProtocolError("malformed fragment")

        identifier = int(match.group(1), 16)
        sender_tag = int(match.group(2), 16)
        receiver_tag = int(match.group(3), 16)
        index = int(match.group(4))
        total = int(match.group(5))
        piece = match.group(6)

        if receiver_tag != 0 and our_tag != 0 and receiver_tag != our_tag:
            raise ProtocolError("fragment addressed to another instance")
        if index == 0 or total == 0 or index > total or not piece:
            raise ProtocolError("illegal fragment index")

        self._expire()
        key = (identifier, sender_tag)
        buf = self._buffers.get(key)
        if buf is None or buf["total"] != total:
            buf = {
                "total": total,
                "pieces": [None] * total,
                "count": 0,
                "created": time.time(),
            }
            self._buffers[key] = buf

        if buf["pieces"][index - 1] is not None:
            raise ProtocolError("duplicate fragment")

        buf["pieces"][index - 1] = piece
        buf["count"] += 1

        if buf["count"] == buf["total"]:
            del self._buffers[key]
            return "".join(buf["pieces"])
        return None
