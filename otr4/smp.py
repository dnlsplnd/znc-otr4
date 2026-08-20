"""The Socialist Millionaires' Protocol over Ed448.

SMP lets two people confirm they share a secret (a password, an answer to a
question) without revealing it, and thereby authenticate each other's long-term
keys without comparing fingerprints by hand. The secret is bound to both
fingerprints and the session id, so a man-in-the-middle cannot relay it.
"""

from . import ed448
from .crypto import USAGE_SMP_SECRET, hash_to_scalar, hwc
from .proto import ProtocolError, Reader, Writer

# SMP state machine
EXPECT1 = 1
EXPECT2 = 2
EXPECT3 = 3
EXPECT4 = 4

# Outcome of a completed run
IN_PROGRESS = "in_progress"
SUCCEEDED = "succeeded"
FAILED = "failed"
ABORTED = "aborted"

SMP_VERSION = 1


class SMPError(Exception):
    """Raised when an SMP message is malformed or a proof does not verify."""


def compute_secret(initiator_fingerprint, responder_fingerprint, ssid, secret):
    """Derive the SMP secret scalar bound to this conversation."""
    payload = (
        bytes([SMP_VERSION])
        + initiator_fingerprint
        + responder_fingerprint
        + ssid
        + Writer().data(secret).bytes()
    )
    return ed448.prune(hwc(USAGE_SMP_SECRET, payload, 57))


def _proof_known_scalar(usage, secret):
    """Prove knowledge of `secret` behind G*secret. Returns (c, d)."""
    r = ed448.random_scalar()
    c = hash_to_scalar(usage, (ed448.G * r).encode())
    d = (r - secret * c) % ed448.q
    return c, d


def _check_known_scalar(usage, public, c, d):
    """Verify a proof produced by _proof_known_scalar."""
    point = (ed448.G * d) + (public * c)
    return c == hash_to_scalar(usage, point.encode())


class SMPStateMachine:
    """Per-conversation SMP state."""

    def __init__(self):
        self.state = EXPECT1
        self.question = None
        self.reset_secrets()

    def reset_secrets(self):
        self.x = None
        self.a2 = self.a3 = None
        self.b3 = None
        self.g2 = self.g3 = None
        self.g3a = self.g3b = None
        self.pa_pb = None
        self.qa_qb = None

    def abort(self):
        self.state = EXPECT1
        self.question = None
        self.reset_secrets()

    # -- initiator ----------------------------------------------------------

    def start(self, secret_scalar, question=b""):
        """Build SMP message 1. Returns its serialized TLV value."""
        self.reset_secrets()
        self.x = secret_scalar
        self.a2 = ed448.random_scalar()
        self.a3 = ed448.random_scalar()

        g2a = ed448.G * self.a2
        g3a = ed448.G * self.a3
        c2, d2 = _proof_known_scalar(0x01, self.a2)
        c3, d3 = _proof_known_scalar(0x02, self.a3)

        self.state = EXPECT2
        return (
            Writer()
            .data(question)
            .point(g2a).scalar(c2).scalar(d2)
            .point(g3a).scalar(c3).scalar(d3)
            .bytes()
        )

    # -- responder ----------------------------------------------------------

    def handle_message1(self, payload):
        """Parse SMP1 and return the question; the reply needs the secret."""
        reader = Reader(payload)
        question = reader.data()
        g2a = reader.point()
        c2, d2 = reader.scalar(), reader.scalar()
        g3a = reader.point()
        c3, d3 = reader.scalar(), reader.scalar()

        if not _check_known_scalar(0x01, g2a, c2, d2):
            raise SMPError("invalid proof for G2a")
        if not _check_known_scalar(0x02, g3a, c3, d3):
            raise SMPError("invalid proof for G3a")

        self._pending = (g2a, g3a)
        self.question = question
        return question

    def reply_message2(self, secret_scalar):
        """Build SMP message 2 once the user has supplied their secret."""
        g2a, g3a = self._pending
        y = secret_scalar

        b2 = ed448.random_scalar()
        self.b3 = ed448.random_scalar()
        g2b = ed448.G * b2
        g3b = ed448.G * self.b3
        c2, d2 = _proof_known_scalar(0x03, b2)
        c3, d3 = _proof_known_scalar(0x04, self.b3)

        self.g2 = g2a * b2
        self.g3 = g3a * self.b3
        self.g3a = g3a

        r4 = ed448.random_scalar()
        pb = self.g3 * r4
        qb = (ed448.G * r4) + (self.g2 * y)

        r5 = ed448.random_scalar()
        r6 = ed448.random_scalar()
        cp = hash_to_scalar(
            0x05,
            (self.g3 * r5).encode()
            + ((ed448.G * r5) + (self.g2 * r6)).encode(),
        )
        d5 = (r5 - r4 * cp) % ed448.q
        d6 = (r6 - y * cp) % ed448.q

        self.pb, self.qb = pb, qb
        self.state = EXPECT3
        return (
            Writer()
            .point(g2b).scalar(c2).scalar(d2)
            .point(g3b).scalar(c3).scalar(d3)
            .point(pb).point(qb)
            .scalar(cp).scalar(d5).scalar(d6)
            .bytes()
        )

    # -- initiator, second round -------------------------------------------

    def handle_message2(self, payload):
        """Verify SMP2 and build SMP message 3."""
        reader = Reader(payload)
        g2b = reader.point()
        c2, d2 = reader.scalar(), reader.scalar()
        g3b = reader.point()
        c3, d3 = reader.scalar(), reader.scalar()
        pb, qb = reader.point(), reader.point()
        cp, d5, d6 = reader.scalar(), reader.scalar(), reader.scalar()

        if not _check_known_scalar(0x03, g2b, c2, d2):
            raise SMPError("invalid proof for G2b")
        if not _check_known_scalar(0x04, g3b, c3, d3):
            raise SMPError("invalid proof for G3b")

        self.g2 = g2b * self.a2
        self.g3 = g3b * self.a3
        self.g3b = g3b

        check = hash_to_scalar(
            0x05,
            ((self.g3 * d5) + (pb * cp)).encode()
            + ((ed448.G * d5) + (self.g2 * d6) + (qb * cp)).encode(),
        )
        if check != cp:
            raise SMPError("invalid proof for Pb and Qb")

        r4 = ed448.random_scalar()
        pa = self.g3 * r4
        qa = (ed448.G * r4) + (self.g2 * self.x)

        r5 = ed448.random_scalar()
        r6 = ed448.random_scalar()
        cp_out = hash_to_scalar(
            0x06,
            (self.g3 * r5).encode()
            + ((ed448.G * r5) + (self.g2 * r6)).encode(),
        )
        d5_out = (r5 - r4 * cp_out) % ed448.q
        d6_out = (r6 - self.x * cp_out) % ed448.q

        qa_qb = qa - qb
        ra = qa_qb * self.a3

        r7 = ed448.random_scalar()
        cr = hash_to_scalar(
            0x07,
            (ed448.G * r7).encode() + (qa_qb * r7).encode(),
        )
        d7 = (r7 - self.a3 * cr) % ed448.q

        self.pa_pb = pa - pb
        self.qa_qb = qa_qb
        self.state = EXPECT4
        return (
            Writer()
            .point(pa).point(qa)
            .scalar(cp_out).scalar(d5_out).scalar(d6_out)
            .point(ra).scalar(cr).scalar(d7)
            .bytes()
        )

    # -- responder, second round -------------------------------------------

    def handle_message3(self, payload):
        """Verify SMP3, build SMP message 4 and decide the outcome.

        Returns (reply_payload, outcome).
        """
        reader = Reader(payload)
        pa, qa = reader.point(), reader.point()
        cp, d5, d6 = reader.scalar(), reader.scalar(), reader.scalar()
        ra = reader.point()
        cr, d7 = reader.scalar(), reader.scalar()

        check = hash_to_scalar(
            0x06,
            ((self.g3 * d5) + (pa * cp)).encode()
            + ((ed448.G * d5) + (self.g2 * d6) + (qa * cp)).encode(),
        )
        if check != cp:
            raise SMPError("invalid proof for Pa and Qa")

        qa_qb = qa - self.qb
        check_r = hash_to_scalar(
            0x07,
            ((ed448.G * d7) + (self.g3a * cr)).encode()
            + ((qa_qb * d7) + (ra * cr)).encode(),
        )
        if check_r != cr:
            raise SMPError("invalid proof for Ra")

        rb = qa_qb * self.b3
        r7 = ed448.random_scalar()
        cr_out = hash_to_scalar(
            0x08,
            (ed448.G * r7).encode() + (qa_qb * r7).encode(),
        )
        d7_out = (r7 - self.b3 * cr_out) % ed448.q

        outcome = SUCCEEDED if (pa - self.pb) == (ra * self.b3) else FAILED

        reply = (
            Writer()
            .point(rb).scalar(cr_out).scalar(d7_out)
            .bytes()
        )
        self.state = EXPECT1
        self.reset_secrets()
        return reply, outcome

    # -- initiator, conclusion ---------------------------------------------

    def handle_message4(self, payload):
        """Verify SMP4 and decide the outcome."""
        reader = Reader(payload)
        rb = reader.point()
        cr, d7 = reader.scalar(), reader.scalar()

        check = hash_to_scalar(
            0x08,
            ((ed448.G * d7) + (self.g3b * cr)).encode()
            + ((self.qa_qb * d7) + (rb * cr)).encode(),
        )
        if check != cr:
            raise SMPError("invalid proof for Rb")

        outcome = SUCCEEDED if self.pa_pb == (rb * self.a3) else FAILED
        self.state = EXPECT1
        self.reset_secrets()
        return outcome
