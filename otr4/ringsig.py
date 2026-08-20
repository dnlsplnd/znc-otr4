"""Ring signature authentication (RSig / RVrf) used by the OTRv4 DAKE.

A ring signature proves knowledge of the private key behind one of three
public keys without revealing which one. This is what gives OTRv4 its
deniability: a transcript could have been produced by either participant (or
by the holder of a forging key), so it proves nothing to a third party.
"""

from . import ed448
from .crypto import USAGE_AUTH, hash_to_scalar
from .proto import ProtocolError, Reader, Writer

RING_SIG_BYTES = 6 * ed448.SCALAR_BYTES


class RingSignature:
    """The sigma value: three (challenge, response) scalar pairs."""

    __slots__ = ("c1", "r1", "c2", "r2", "c3", "r3")

    def __init__(self, c1, r1, c2, r2, c3, r3):
        self.c1, self.r1 = c1, r1
        self.c2, self.r2 = c2, r2
        self.c3, self.r3 = c3, r3

    def serialize(self):
        return (
            Writer()
            .scalar(self.c1).scalar(self.r1)
            .scalar(self.c2).scalar(self.r2)
            .scalar(self.c3).scalar(self.r3)
            .bytes()
        )

    @classmethod
    def parse(cls, reader):
        return cls(*(reader.scalar() for _ in range(6)))


def _challenge(A1, A2, A3, T1, T2, T3, message):
    """c = HashToScalar(usage_auth || G || q || A1||A2||A3 || T1||T2||T3 || m)."""
    data = (
        ed448.G.encode()
        + ed448.encode_scalar(ed448.q)
        + A1.encode() + A2.encode() + A3.encode()
        + T1.encode() + T2.encode() + T3.encode()
        + message
    )
    return hash_to_scalar(USAGE_AUTH, data)


def authenticate(secret, public, ring, message):
    """RSig: sign `message` proving knowledge of one key in `ring`.

    `ring` is the ordered triple of public keys; `public` must be one of them
    and `secret` its private scalar.
    """
    A1, A2, A3 = ring
    try:
        index = [A1, A2, A3].index(public)
    except ValueError:
        raise ValueError("public key is not a member of the ring")

    # Random challenge/response pairs for the two keys we do not own, and a
    # random nonce for the one we do.
    t = ed448.random_scalar()
    c = [ed448.random_scalar() for _ in range(3)]
    r = [ed448.random_scalar() for _ in range(3)]

    T = []
    for i, A in enumerate((A1, A2, A3)):
        if i == index:
            T.append(ed448.G * t)
        else:
            T.append((ed448.G * r[i]) + (A * c[i]))

    challenge = _challenge(A1, A2, A3, T[0], T[1], T[2], message)

    others = [i for i in range(3) if i != index]
    c[index] = (challenge - c[others[0]] - c[others[1]]) % ed448.q
    r[index] = (t - c[index] * secret) % ed448.q

    return RingSignature(c[0], r[0], c[1], r[1], c[2], r[2])


def verify(ring, sigma, message):
    """RVrf: check a ring signature. Returns True or False, never raises."""
    try:
        A1, A2, A3 = ring
        pairs = ((sigma.c1, sigma.r1), (sigma.c2, sigma.r2), (sigma.c3, sigma.r3))
        T = [
            (ed448.G * r) + (A * c)
            for A, (c, r) in zip((A1, A2, A3), pairs)
        ]
        challenge = _challenge(A1, A2, A3, T[0], T[1], T[2], message)
        total = (sigma.c1 + sigma.c2 + sigma.c3) % ed448.q
        return challenge == total
    except (ValueError, AttributeError, ed448.InvalidPoint):
        return False
