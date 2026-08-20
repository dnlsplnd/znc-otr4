"""OTRv4 Client Profiles.

A Client Profile binds a client's instance tag, long-term Ed448 public key,
forging key and supported versions together under an Ed448 signature, with an
expiry date. Profiles are exchanged during the DAKE and authenticated by it.

This implementation is OTRv4-only: it never emits the optional OTRv3 DSA key
(field 0x0006) or transitional signature (field 0x0007), and ignores them on
receipt.
"""

import time

from . import ed448
from .crypto import USAGE_FINGERPRINT, hwc
from .proto import ProtocolError, Reader, Writer

FIELD_INSTANCE_TAG = 0x0001
FIELD_PUBKEY = 0x0002
FIELD_FORGING_KEY = 0x0003
FIELD_VERSIONS = 0x0004
FIELD_EXPIRATION = 0x0005
FIELD_DSA_KEY = 0x0006
FIELD_TRANSITIONAL_SIG = 0x0007

PUBKEY_TYPE = 0x0010
SHARED_PREKEY_TYPE = 0x0011
FORGING_KEY_TYPE = 0x0012

SIGNATURE_BYTES = 114

# Recommended by the spec: one week, with a day of grace for clock skew.
DEFAULT_LIFETIME = 7 * 24 * 3600
EXPIRY_GRACE = 24 * 3600


def fingerprint(public_key, forging_key):
    """HWC(usage_fingerprint || H || F, 56) -- the 56-byte OTRv4 fingerprint."""
    return hwc(USAGE_FINGERPRINT, public_key.encode() + forging_key.encode(), 56)


def format_fingerprint(digest):
    """Render a fingerprint as spaced uppercase hex, in groups of four bytes."""
    hexed = digest.hex().upper()
    return " ".join(hexed[i:i + 8] for i in range(0, len(hexed), 8))


class ClientProfile:
    """A parsed or freshly built Client Profile."""

    def __init__(self, instance_tag, public_key, forging_key, versions,
                 expiration, signature=b""):
        self.instance_tag = instance_tag
        self.public_key = public_key
        self.forging_key = forging_key
        self.versions = versions
        self.expiration = expiration
        self.signature = signature

    # -- serialization ------------------------------------------------------

    def _body(self):
        """Everything before the signature: field count followed by fields."""
        writer = Writer()
        writer.int(5)
        writer.short(FIELD_INSTANCE_TAG).int(self.instance_tag)
        writer.short(FIELD_PUBKEY)
        writer.raw(PUBKEY_TYPE.to_bytes(2, "little")).point(self.public_key)
        writer.short(FIELD_FORGING_KEY)
        writer.raw(FORGING_KEY_TYPE.to_bytes(2, "little")).point(self.forging_key)
        writer.short(FIELD_VERSIONS).data(self.versions.encode("utf-8"))
        writer.short(FIELD_EXPIRATION).long(self.expiration)
        return writer.bytes()

    def serialize(self):
        return self._body() + self.signature

    @classmethod
    def create(cls, instance_tag, sym_key, forging_key, versions="4",
               lifetime=DEFAULT_LIFETIME):
        """Build and sign a new Client Profile."""
        profile = cls(
            instance_tag=instance_tag,
            public_key=ed448.public_from_symkey(sym_key),
            forging_key=forging_key,
            versions=versions,
            expiration=int(time.time()) + lifetime,
        )
        profile.signature = ed448.sign(sym_key, profile._body())
        return profile

    @classmethod
    def parse(cls, reader):
        """Parse a Client Profile from a Reader positioned at its start."""
        start = reader.tell()
        count = reader.int()
        if count > 16:
            raise ProtocolError("client profile has too many fields")

        instance_tag = public_key = forging_key = versions = expiration = None
        for _ in range(count):
            field_type = reader.short()
            if field_type == FIELD_INSTANCE_TAG:
                instance_tag = reader.int()
            elif field_type == FIELD_PUBKEY:
                if int.from_bytes(reader.raw(2), "little") != PUBKEY_TYPE:
                    raise ProtocolError("unexpected public key type")
                public_key = reader.point()
            elif field_type == FIELD_FORGING_KEY:
                if int.from_bytes(reader.raw(2), "little") != FORGING_KEY_TYPE:
                    raise ProtocolError("unexpected forging key type")
                forging_key = reader.point()
            elif field_type == FIELD_VERSIONS:
                versions = reader.data().decode("utf-8", "replace")
            elif field_type == FIELD_EXPIRATION:
                expiration = reader.long()
            elif field_type == FIELD_DSA_KEY:
                # OTRv3 DSA public key: four MPIs. Parsed to stay in sync, unused.
                reader.short()
                for _ in range(4):
                    reader.mpi()
            elif field_type == FIELD_TRANSITIONAL_SIG:
                reader.raw(40)
            else:
                raise ProtocolError("unknown client profile field 0x%04x" % field_type)

        body = reader.slice_from(start)
        signature = reader.raw(SIGNATURE_BYTES)

        missing = [
            name for name, value in (
                ("instance tag", instance_tag), ("public key", public_key),
                ("forging key", forging_key), ("versions", versions),
                ("expiration", expiration),
            ) if value is None
        ]
        if missing:
            raise ProtocolError("client profile missing: %s" % ", ".join(missing))

        profile = cls(instance_tag, public_key, forging_key, versions,
                      expiration, signature)
        profile._signed_body = body
        return profile

    # -- validation ---------------------------------------------------------

    def signed_body(self):
        return getattr(self, "_signed_body", None) or self._body()

    def validate(self, expected_instance_tag=None, now=None):
        """Validate per the spec. Returns None if valid, else a reason string."""
        if not self.signature:
            return "missing signature"
        if not ed448.verify(self.public_key.encode(), self.signature,
                            self.signed_body()):
            return "bad profile signature"
        if expected_instance_tag is not None and \
                self.instance_tag != expected_instance_tag:
            return "instance tag mismatch"
        now = int(time.time()) if now is None else now
        if self.expiration + EXPIRY_GRACE < now:
            return "profile expired"
        if "4" not in self.versions:
            return "profile does not advertise version 4"
        if not self.public_key.is_valid():
            return "invalid long-term public key"
        if not self.forging_key.is_valid():
            return "invalid forging key"
        return None

    def fingerprint(self):
        return fingerprint(self.public_key, self.forging_key)

    def expires_in(self):
        return self.expiration - int(time.time())
