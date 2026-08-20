"""Ed448-Goldilocks curve arithmetic for OTRv4.

Implements the untwisted Edwards curve

    x^2 + y^2 = 1 + d*x^2*y^2   (mod p),  d = -39081, p = 2^448 - 2^224 - 1

together with the RFC 8032 point/scalar encodings and Ed448 (pure, dom4 with
flag 0 and empty context) signing and verification, which OTRv4 uses for
Client Profile signatures.

Points are held in projective coordinates (X:Y:Z) with x = X/Z, y = Y/Z so
that additions and doublings need no field inversion; a single inversion is
performed when a point is encoded.

SECURITY NOTE: this is a pure-Python implementation. Field and scalar
arithmetic use Python integers, so operations are *not* constant time and the
interpreter may leave copies of secrets in memory. It resists the network
attacker the OTRv4 protocol is designed against, but not an attacker able to
measure precise local timing or read process memory.
"""

import hashlib
import os

# --- Curve parameters (OTRv4 spec, "Elliptic Curve Parameters") -------------

p = 2**448 - 2**224 - 1
d = -39081 % p

# Order of the base point.
q = 2**446 - 13818066809895115352007386748515426880336692474882178609894547503885

# Cofactor
COFACTOR = 4

POINT_BYTES = 57
SCALAR_BYTES = 57

_BASE_X = int(
    "224580040295924300187604334099896036246789641632564134246125461686950"
    "415467406032909029192869357953282578032075146446173674602635247710"
)
_BASE_Y = int(
    "298819210078481492676017930443930673437544040154080242095928241372331"
    "506189835876003536878655418784733982303233503462500531545062832660"
)


class InvalidPoint(ValueError):
    """Raised when a byte string does not decode to a valid curve point."""


class Point:
    """A point on Ed448-Goldilocks in projective coordinates."""

    __slots__ = ("X", "Y", "Z")

    def __init__(self, X, Y, Z=1):
        self.X = X % p
        self.Y = Y % p
        self.Z = Z % p

    # -- basic predicates ---------------------------------------------------

    def __eq__(self, other):
        if not isinstance(other, Point):
            return NotImplemented
        return (
            (self.X * other.Z - other.X * self.Z) % p == 0
            and (self.Y * other.Z - other.Y * self.Z) % p == 0
        )

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __hash__(self):
        return hash(self.encode())

    def is_identity(self):
        return self.X % p == 0 and (self.Y - self.Z) % p == 0

    def affine(self):
        zinv = pow(self.Z, p - 2, p)
        return (self.X * zinv) % p, (self.Y * zinv) % p

    # -- group law ----------------------------------------------------------

    def __add__(self, other):
        # add-2007-bl-3 for Edwards curves with a = 1
        A = (self.Z * other.Z) % p
        B = (A * A) % p
        C = (self.X * other.X) % p
        D = (self.Y * other.Y) % p
        E = (d * C * D) % p
        F = (B - E) % p
        G = (B + E) % p
        H = ((self.X + self.Y) * (other.X + other.Y) - C - D) % p
        X3 = (A * F * H) % p
        Y3 = (A * G * (D - C)) % p
        Z3 = (F * G) % p
        return Point(X3, Y3, Z3)

    def double(self):
        # dbl-2007-bl for Edwards curves with a = 1
        B = ((self.X + self.Y) ** 2) % p
        C = (self.X * self.X) % p
        D = (self.Y * self.Y) % p
        E = (C + D) % p
        H = (self.Z * self.Z) % p
        J = (E - 2 * H) % p
        X3 = ((B - E) * J) % p
        Y3 = (E * (C - D)) % p
        Z3 = (E * J) % p
        return Point(X3, Y3, Z3)

    def __neg__(self):
        return Point(-self.X, self.Y, self.Z)

    def __sub__(self, other):
        return self + (-other)

    def __mul__(self, k):
        """Scalar multiplication using a fixed 4-bit window."""
        k = k % q
        if k == 0:
            return identity()
        # Precompute 1P .. 15P
        table = [None] * 16
        table[1] = self
        table[2] = self.double()
        for i in range(3, 16):
            table[i] = table[i - 1] + self
        result = identity()
        # 448 bits -> 112 nibbles, most significant first
        for shift in range(444, -4, -4):
            result = result.double().double().double().double()
            nib = (k >> shift) & 0xF
            if nib:
                result = result + table[nib]
        return result

    __rmul__ = __mul__

    # -- encoding -----------------------------------------------------------

    def encode(self):
        """Encode as 57 bytes, little-endian y with the x sign in bit 455."""
        x, y = self.affine()
        buf = bytearray(y.to_bytes(POINT_BYTES, "little"))
        buf[56] |= (x & 1) << 7
        return bytes(buf)

    def is_on_curve(self):
        x, y = self.affine()
        if not (0 <= x < p and 0 <= y < p):
            return False
        lhs = (x * x + y * y) % p
        rhs = (1 + d * x * x % p * (y * y)) % p
        return lhs == rhs

    def is_valid(self):
        """Full OTRv4 point validation: on the curve, not identity, order q."""
        if self.is_identity():
            return False
        if not self.is_on_curve():
            return False
        return (self * q).is_identity()


def identity():
    return Point(0, 1, 1)


def base_point():
    return Point(_BASE_X, _BASE_Y, 1)


G = base_point()


def decode_point(data):
    """Decode a 57-byte POINT. Raises InvalidPoint on malformed input."""
    if len(data) != POINT_BYTES:
        raise InvalidPoint("point must be %d bytes, got %d" % (POINT_BYTES, len(data)))
    val = int.from_bytes(data, "little")
    x_0 = (val >> 455) & 1
    y = val & ((1 << 455) - 1)
    if y >= p:
        raise InvalidPoint("y coordinate out of range")

    # x^2 = (y^2 - 1) / (d*y^2 - 1)
    y2 = (y * y) % p
    num = (y2 - 1) % p
    denom = (d * y2 - 1) % p
    if denom == 0:
        raise InvalidPoint("zero denominator")

    # x = num^3 * denom * (num^5 * denom^3)^((p-3)/4)
    num3 = pow(num, 3, p)
    num5 = pow(num, 5, p)
    denom3 = pow(denom, 3, p)
    x = (num3 * denom % p) * pow(num5 * denom3 % p, (p - 3) // 4, p) % p

    if (denom * x * x - num) % p != 0:
        raise InvalidPoint("no square root exists")
    if x == 0 and x_0 == 1:
        raise InvalidPoint("invalid sign for zero x")
    if x_0 != (x & 1):
        x = (p - x) % p
    return Point(x, y, 1)


def decode_valid_point(data):
    """Decode and fully validate a point, as OTRv4 requires for wire input."""
    point = decode_point(data)
    if not point.is_valid():
        raise InvalidPoint("point is not a valid Ed448 group element")
    return point


# --- Scalars ----------------------------------------------------------------


def decode_scalar(data):
    """Decode a 57-byte little-endian SCALAR, reduced mod q."""
    if len(data) != SCALAR_BYTES:
        raise ValueError("scalar must be %d bytes, got %d" % (SCALAR_BYTES, len(data)))
    return int.from_bytes(data, "little") % q


def encode_scalar(value):
    """Encode an integer as a 57-byte little-endian SCALAR."""
    return (value % q).to_bytes(SCALAR_BYTES, "little")


def prune(buf):
    """Prune a 57-byte buffer into an Ed448 secret scalar.

    Clears the two least significant bits of the first byte, clears the last
    byte entirely, and sets the high bit of the second-to-last byte.
    """
    b = bytearray(buf[:57])
    if len(b) != 57:
        raise ValueError("prune expects 57 bytes")
    b[0] &= 0xFC
    b[55] |= 0x80
    b[56] = 0x00
    return int.from_bytes(bytes(b), "little")


def random_scalar():
    """A random value in Z_q, hashed and pruned as the spec requires."""
    h = hashlib.shake_256(os.urandom(57)).digest(57)
    return prune(h)


def keypair():
    """Generate an ephemeral ECDH keypair (secret scalar, public Point)."""
    secret = random_scalar()
    return secret, G * secret


# --- Ed448 (RFC 8032) signatures --------------------------------------------

_SIG_PREFIX = b"SigEd448" + bytes([0]) + bytes([0])  # dom4: flag 0, empty context


def _shake(*chunks, length):
    h = hashlib.shake_256()
    for chunk in chunks:
        h.update(chunk)
    return h.digest(length)


def secret_from_symkey(sym_key):
    """Derive the Ed448 secret scalar and signing prefix from a symmetric key."""
    if len(sym_key) != 57:
        raise ValueError("symmetric key must be 57 bytes")
    h = _shake(sym_key, length=114)
    secret = prune(h[:57])
    prefix = h[57:]
    return secret, prefix


def public_from_symkey(sym_key):
    secret, _ = secret_from_symkey(sym_key)
    return G * secret


def generate_symkey():
    return os.urandom(57)


def sign(sym_key, message):
    """Ed448 signature (114 bytes) over `message`."""
    secret, prefix = secret_from_symkey(sym_key)
    public = (G * secret).encode()
    r = int.from_bytes(_shake(_SIG_PREFIX, prefix, message, length=114), "little") % q
    R = (G * r).encode()
    k = int.from_bytes(_shake(_SIG_PREFIX, R, public, message, length=114), "little") % q
    S = (r + k * secret) % q
    return R + S.to_bytes(57, "little")


def verify(public_bytes, signature, message):
    """Verify an Ed448 signature. Returns True/False, never raises."""
    try:
        if len(signature) != 114 or len(public_bytes) != POINT_BYTES:
            return False
        R = decode_point(signature[:57])
        S = int.from_bytes(signature[57:], "little")
        if S >= q:
            return False
        A = decode_point(public_bytes)
        k = int.from_bytes(
            _shake(_SIG_PREFIX, signature[:57], public_bytes, message, length=114),
            "little",
        ) % q
        return (G * S) == (R + (A * k))
    except (InvalidPoint, ValueError):
        return False
