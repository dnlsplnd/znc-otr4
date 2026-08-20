"""The OTRv4 protocol state machine for a single correspondent.

This module is transport agnostic: `Session` consumes and produces strings as
they would appear in a chat message, and the plugin layer moves them over IRC.

Interoperability notes
----------------------
Two points are left to the implementer by the draft specification, and are
fixed here as follows.

`phi` (shared session state) is built from the two instance tags and the four
"first" ratchet keys, ordered by instance tag so that both sides compute the
same bytes, followed by the two participant identifiers ("network/nick",
lowercased) in lexicographic order. Binding the nicks means a DAKE completed
with one person cannot be relayed into a conversation with another.

Diffie-Hellman values inside hashed transcripts are serialized with their MPI
length prefix, so a transcript cannot be made ambiguous by a value with leading
zero bytes.
"""

import hashlib
import time

from . import crypto, ed448, profile as profile_mod, proto, ratchet, ringsig, smp
from .proto import ProtocolError, Reader, Writer

# Protocol states
STATE_START = "start"
STATE_WAITING_AUTH_R = "waiting_auth_r"
STATE_WAITING_AUTH_I = "waiting_auth_i"
STATE_ENCRYPTED = "encrypted"
STATE_FINISHED = "finished"

# How long a session may sit idle before its keys are discarded.
SESSION_EXPIRY = 2 * 3600

# How long an unanswered or failed handshake may sit before it is abandoned.
# While a DAKE is in flight outgoing messages are queued rather than sent in
# the clear, so a handshake that can never complete must not be allowed to go
# on collecting them forever.
DAKE_TIMEOUT = 120

# Messages larger than this are fragmented before hitting IRC.
DEFAULT_MAX_SIZE = 400


class Result:
    """What the caller should do after feeding a message to a Session."""

    def __init__(self):
        self.display = None        # text to show the user, if any
        self.to_send = []          # wire strings to transmit to the peer
        self.events = []           # (kind, detail) notices for the UI

    def event(self, kind, detail=None):
        self.events.append((kind, detail))
        return self

    def __repr__(self):
        return "Result(display=%r, to_send=%d, events=%r)" % (
            self.display, len(self.to_send), self.events)


class Account:
    """Long-term identity: the Ed448 key, forging key and instance tag."""

    def __init__(self, sym_key, forging_sym_key, instance_tag, versions="4"):
        self.sym_key = sym_key
        self.forging_sym_key = forging_sym_key
        self.instance_tag = instance_tag
        self.versions = versions
        self.secret, _prefix = ed448.secret_from_symkey(sym_key)
        self.public_key = ed448.G * self.secret
        self.forging_key = ed448.public_from_symkey(forging_sym_key)
        self._profile = None

    @classmethod
    def generate(cls, instance_tag=None):
        return cls(
            sym_key=ed448.generate_symkey(),
            forging_sym_key=ed448.generate_symkey(),
            instance_tag=instance_tag or proto.generate_instance_tag(),
        )

    def profile(self):
        """The current Client Profile, regenerated when it nears expiry."""
        if self._profile is None or self._profile.expires_in() < 24 * 3600:
            self._profile = profile_mod.ClientProfile.create(
                self.instance_tag, self.sym_key, self.forging_key, self.versions)
        return self._profile

    def fingerprint(self):
        return profile_mod.fingerprint(self.public_key, self.forging_key)


class Session:
    """One OTRv4 conversation with one correspondent."""

    def __init__(self, account, our_id, their_id, max_size=DEFAULT_MAX_SIZE,
                 policy=None):
        self.account = account
        self.our_id = our_id.lower()
        self.their_id = their_id.lower()
        self.max_size = max_size
        self.policy = policy or {}

        self.state = STATE_START
        self.their_instance_tag = 0
        self.their_profile = None
        self.ratchet = ratchet.DoubleRatchet()
        self.ssid = None
        self.smp = smp.SMPStateMachine()
        self.assembler = proto.FragmentAssembler()

        self.last_activity = time.time()
        self.outgoing_queue = []
        self._dake = {}
        self._sent_whitespace = False
        self._answered_identity = None
        self._last_auth_r = None

    # -- helpers ------------------------------------------------------------

    @property
    def our_instance_tag(self):
        return self.account.instance_tag

    def is_encrypted(self):
        return self.state == STATE_ENCRYPTED

    def their_fingerprint(self):
        if self.their_profile is None:
            return None
        return self.their_profile.fingerprint()

    def _wire(self, payload):
        """Encode and fragment an outgoing binary message."""
        text = proto.encode_message(payload)
        return proto.fragment(text, self.our_instance_tag,
                              self.their_instance_tag, self.max_size)

    def _phi(self):
        """Shared session state bound into the DAKE transcript."""
        dake = self._dake
        ours = (self.our_instance_tag, dake["our_ecdh_first"][1],
                dake["our_dh_first"][1])
        theirs = (self.their_instance_tag, dake["their_ecdh_first"],
                  dake["their_dh_first"])
        first, second = sorted([ours, theirs], key=lambda item: item[0])

        ids = sorted([self.our_id, self.their_id])
        writer = Writer()
        writer.int(first[0]).int(second[0])
        writer.point(first[1]).mpi(first[2])
        writer.point(second[1]).mpi(second[2])
        writer.data(ids[0].encode("utf-8")).data(ids[1].encode("utf-8"))
        return writer.bytes()

    def _auth_transcript(self, is_auth_i, bob_profile, alice_profile,
                         Y, X, B, A):
        """Compute `t`, the value the ring signature authenticates."""
        if is_auth_i:
            usage_bob = crypto.USAGE_AUTH_I_BOB_CLIENT_PROFILE
            usage_alice = crypto.USAGE_AUTH_I_ALICE_CLIENT_PROFILE
            usage_phi = crypto.USAGE_AUTH_I_PHI
        else:
            usage_bob = crypto.USAGE_AUTH_R_BOB_CLIENT_PROFILE
            usage_alice = crypto.USAGE_AUTH_R_ALICE_CLIENT_PROFILE
            usage_phi = crypto.USAGE_AUTH_R_PHI

        writer = Writer()
        writer.byte(0x01 if is_auth_i else 0x00)
        writer.raw(crypto.hwc(usage_bob, bob_profile, 64))
        writer.raw(crypto.hwc(usage_alice, alice_profile, 64))
        writer.point(Y).point(X).mpi(B).mpi(A)
        writer.raw(crypto.hwc(usage_phi, self._phi(), 64))
        return writer.bytes()

    def _abandon_dake(self, result, reason):
        """Unwind a handshake that cannot complete.

        Leaving the session in a WAITING state would wedge it: `send()` queues
        rather than transmits while a DAKE is in flight, so every later message
        would be swallowed with no way back short of reloading the plugin.
        Returning to START restores plaintext behaviour, and the messages that
        were queued are handed back so the user can be told they never went
        out rather than having them silently vanish -- or silently appear much
        later, in the middle of some other conversation.
        """
        unsent = list(self.outgoing_queue)
        self.outgoing_queue = []
        self._reset()
        self.state = STATE_START
        if reason:
            result.event("error", reason)
        if unsent:
            result.event("dake_failed", unsent)
        return result

    def _reset(self):
        self.ratchet.wipe()
        self.ratchet = ratchet.DoubleRatchet()
        self.smp.abort()
        self.ssid = None
        self._dake = {}
        self._answered_identity = None
        self._last_auth_r = None

    # -- starting and ending ------------------------------------------------

    def start(self):
        """Request an OTRv4 conversation by sending an Identity message."""
        result = Result()
        result.to_send.extend(self._send_identity())
        result.event("starting")
        return result

    def query(self):
        """Advertise OTRv4 support with a query message."""
        result = Result()
        result.to_send.append(proto.query_message(self.account.versions))
        return result

    def _send_identity(self):
        self._reset()
        our_ecdh = ed448.keypair()
        our_dh = crypto.dh_keypair()
        our_ecdh_first = ed448.keypair()
        our_dh_first = crypto.dh_keypair()

        self._dake = {
            "role": "bob",
            "our_ecdh": our_ecdh,
            "our_dh": our_dh,
            "our_ecdh_first": our_ecdh_first,
            "our_dh_first": our_dh_first,
            "our_profile": self.account.profile().serialize(),
        }

        payload = (
            proto.message_header(proto.MSG_IDENTITY, self.our_instance_tag,
                                 self.their_instance_tag)
            + self._dake["our_profile"]
            + Writer()
            .point(our_ecdh[1]).mpi(our_dh[1])
            .point(our_ecdh_first[1]).mpi(our_dh_first[1])
            .bytes()
        )
        self.state = STATE_WAITING_AUTH_R
        self.last_activity = time.time()
        return self._wire(payload)

    def end(self):
        """Tear down the conversation, sending a Disconnected TLV."""
        result = Result()
        if self.state == STATE_ENCRYPTED:
            self.ratchet.reveal_all_skipped_macs()
            tlvs = [(proto.TLV_DISCONNECTED, b"")]
            try:
                result.to_send.extend(
                    self._encrypt(b"", tlvs, proto.FLAG_IGNORE_UNREADABLE))
            except ratchet.RatchetError:
                pass
        self._reset()
        self.state = STATE_START
        result.event("ended")
        return result

    def reset(self):
        """Abandon whatever is in progress and return to the start state.

        Ending an encrypted conversation tells the peer; abandoning a
        half-finished handshake has nobody to tell, but both leave the session
        usable again, which is what a user asking to start over wants.
        """
        if self.state == STATE_ENCRYPTED:
            return self.end()
        return self._abandon_dake(Result(), None)

    def expire_if_idle(self, now=None):
        """Expire an idle session, per the spec's Session Expiration section.

        This also collects handshakes that were started and never answered,
        which would otherwise queue outgoing messages indefinitely.
        """
        now = now or time.time()
        if self.state in (STATE_WAITING_AUTH_R, STATE_WAITING_AUTH_I):
            if now - self.last_activity < DAKE_TIMEOUT:
                return None
            return self._abandon_dake(Result(), "the OTRv4 handshake timed out")
        if self.state != STATE_ENCRYPTED:
            return None
        if now - self.last_activity < SESSION_EXPIRY:
            return None
        result = self.end()
        result.events = [("expired", None)]
        return result

    # -- sending ------------------------------------------------------------

    def send(self, text):
        """Prepare an outgoing user message.

        Returns a Result whose `to_send` holds what to transmit. When the
        session is not yet encrypted the message is queued and a DAKE started.
        """
        result = Result()

        if self.state == STATE_ENCRYPTED:
            result.to_send.extend(self._encrypt(text.encode("utf-8"), []))
            self.last_activity = time.time()
            return result

        if self.state == STATE_FINISHED:
            self.outgoing_queue.append(text)
            result.event("not_delivered")
            return result

        if self.state in (STATE_WAITING_AUTH_R, STATE_WAITING_AUTH_I):
            # A DAKE is in flight. Never fall back to plaintext here: the user
            # has asked for encryption and is watching it being set up.
            self.outgoing_queue.append(text)
            result.event("queued")
            return result

        if self.policy.get("require_encryption"):
            self.outgoing_queue.append(text)
            if self.state == STATE_START:
                result.to_send.extend(self._send_identity())
                result.event("starting")
            else:
                result.event("queued")
            return result

        # Opportunistic: send in the clear, optionally advertising OTR.
        if self.policy.get("send_whitespace_tag") and not self._sent_whitespace \
                and self.state == STATE_START:
            self._sent_whitespace = True
            result.to_send.append(text + proto.whitespace_tag(
                tuple(self.account.versions)))
        else:
            result.to_send.append(text)
        result.event("sent_plaintext")
        return result

    def _encrypt(self, plaintext, tlvs, flags=proto.FLAG_NONE):
        """Build a data message carrying `plaintext` and `tlvs`."""
        keys = self.ratchet.prepare_send()

        body = plaintext
        if tlvs:
            body = body + b"\x00" + proto.encode_tlvs(tlvs)
        elif self.policy.get("pad_messages"):
            body = body + b"\x00" + proto.encode_tlvs(
                [(proto.TLV_PADDING, b"\x00" * _padding_len(len(plaintext)))])

        ciphertext = crypto.chacha20(keys["enc_key"][:32], body)

        sections = (
            proto.message_header(proto.MSG_DATA, self.our_instance_tag,
                                 self.their_instance_tag)
            + Writer()
            .byte(flags)
            .int(keys["pn"]).int(keys["ratchet_id"]).int(keys["message_id"])
            .point(keys["ecdh_public"])
            .mpi(keys["dh_public"] if keys["dh_public"] else 0)
            .data(ciphertext)
            .bytes()
        )
        authenticator = crypto.hcmac(
            crypto.USAGE_AUTHENTICATOR, keys["mac_key"] + sections, 64)
        payload = sections + authenticator + \
            Writer().data(self.ratchet.take_mac_keys_to_reveal()).bytes()
        return self._wire(payload)

    # -- receiving ----------------------------------------------------------

    def receive(self, text):
        """Feed one incoming chat message. Never raises; errors become events."""
        try:
            return self._receive(text)
        except ProtocolError as exc:
            result = Result()
            result.event("error", str(exc))
            return result
        except (ratchet.RatchetError, smp.SMPError) as exc:
            result = Result()
            result.event("error", str(exc))
            return result

    def _receive(self, text):
        stripped = text.strip()

        if stripped.startswith(proto.FRAGMENT_PREFIX):
            assembled = self.assembler.receive(stripped, self.our_instance_tag)
            if assembled is None:
                return Result()
            stripped = assembled.strip()

        if stripped.startswith(proto.ERROR_PREFIX):
            result = Result()
            result.event("remote_error",
                         stripped[len(proto.ERROR_PREFIX):].strip())
            return result

        if stripped.startswith(proto.ENCODED_PREFIX):
            return self._receive_encoded(proto.decode_message(stripped))

        versions = proto.parse_query(stripped)
        if versions:
            return self._receive_query(versions)

        return self._receive_plaintext(text)

    def _receive_query(self, versions):
        result = Result()
        if "4" not in versions:
            result.event("unsupported_version", "".join(sorted(versions)))
            return result
        result.to_send.extend(self._send_identity())
        result.event("starting")
        return result

    def _receive_plaintext(self, text):
        result = Result()
        versions, cleaned = proto.find_whitespace_tag(text)
        result.display = cleaned

        if self.state in (STATE_ENCRYPTED, STATE_FINISHED):
            result.event("received_plaintext")
            return result

        if "4" in versions and self.policy.get("whitespace_start_ake", True):
            result.to_send.extend(self._send_identity())
            result.event("starting")
        elif self.policy.get("require_encryption"):
            result.event("received_plaintext")
        return result

    def _receive_encoded(self, payload):
        version, msg_type, sender_tag, receiver_tag = proto.peek_header(payload)
        if version != proto.PROTOCOL_VERSION:
            result = Result()
            result.event("unsupported_version", str(version))
            return result
        if sender_tag < proto.MIN_INSTANCE_TAG:
            raise ProtocolError("invalid sender instance tag")
        if receiver_tag != 0 and receiver_tag != self.our_instance_tag:
            raise ProtocolError("message for another instance")

        if msg_type == proto.MSG_IDENTITY:
            return self._receive_identity(payload, sender_tag)
        if msg_type == proto.MSG_AUTH_R:
            return self._receive_auth_r(payload, sender_tag, receiver_tag)
        if msg_type == proto.MSG_AUTH_I:
            return self._receive_auth_i(payload, sender_tag, receiver_tag)
        if msg_type == proto.MSG_DATA:
            return self._receive_data(payload, sender_tag, receiver_tag)
        raise ProtocolError("unknown message type 0x%02x" % msg_type)

    # -- DAKE ---------------------------------------------------------------

    def _parse_identity(self, payload):
        reader = Reader(payload)
        reader.short(), reader.byte(), reader.int(), reader.int()
        their_profile = profile_mod.ClientProfile.parse(reader)
        Y = reader.point()
        B = reader.mpi()
        ecdh_first = reader.point()
        dh_first = reader.mpi()
        if not crypto.dh_is_valid(B) or not crypto.dh_is_valid(dh_first):
            raise ProtocolError("invalid DH key in Identity message")
        return their_profile, Y, B, ecdh_first, dh_first

    def _receive_identity(self, payload, sender_tag):
        result = Result()
        their_profile, Y, B, ecdh_first, dh_first = self._parse_identity(payload)

        reason = their_profile.validate(sender_tag)
        if reason:
            result.event("error", "invalid client profile: %s" % reason)
            return result

        # An Identity message may legitimately be resent (both sides opened a
        # DAKE at once, so the winner of the tie-break repeats theirs). Answer
        # a repeat idempotently instead of tearing down what we already built.
        digest = hashlib.shake_256(payload).digest(32)
        if digest == self._answered_identity:
            if self.state == STATE_WAITING_AUTH_I and self._last_auth_r:
                result.to_send.extend(self._last_auth_r)
            return result

        if self.state == STATE_WAITING_AUTH_R:
            # Both sides sent an Identity message; only one may proceed.
            our_b = hashlib.shake_256(
                crypto.dh_to_bytes(self._dake["our_dh"][1])).digest(32)
            their_b = hashlib.shake_256(crypto.dh_to_bytes(B)).digest(32)
            if int.from_bytes(our_b, "big") > int.from_bytes(their_b, "big"):
                # Ours wins: ignore theirs and resend ours.
                result.to_send.extend(self._resend_identity())
                return result

        self.their_instance_tag = sender_tag
        self.their_profile = their_profile
        wire = self._send_auth_r(their_profile, Y, B, ecdh_first, dh_first)
        self._answered_identity = digest
        self._last_auth_r = wire
        result.to_send.extend(wire)
        self.state = STATE_WAITING_AUTH_I
        self.last_activity = time.time()
        return result

    def _resend_identity(self):
        dake = self._dake
        payload = (
            proto.message_header(proto.MSG_IDENTITY, self.our_instance_tag,
                                 self.their_instance_tag)
            + dake["our_profile"]
            + Writer()
            .point(dake["our_ecdh"][1]).mpi(dake["our_dh"][1])
            .point(dake["our_ecdh_first"][1]).mpi(dake["our_dh_first"][1])
            .bytes()
        )
        return self._wire(payload)

    def _send_auth_r(self, their_profile, Y, B, their_ecdh_first, their_dh_first):
        our_ecdh = ed448.keypair()
        our_dh = crypto.dh_keypair()
        our_ecdh_first = ed448.keypair()
        our_dh_first = crypto.dh_keypair()
        our_profile = self.account.profile().serialize()

        self._dake = {
            "role": "alice",
            "our_ecdh": our_ecdh,
            "our_dh": our_dh,
            "our_ecdh_first": our_ecdh_first,
            "our_dh_first": our_dh_first,
            "our_profile": our_profile,
            "their_profile": their_profile.serialize(),
            "their_ecdh": Y,
            "their_dh": B,
            "their_ecdh_first": their_ecdh_first,
            "their_dh_first": their_dh_first,
        }

        transcript = self._auth_transcript(
            False, their_profile.serialize(), our_profile,
            Y, our_ecdh[1], B, our_dh[1])
        ring = [their_profile.forging_key, self.account.public_key, Y]
        sigma = ringsig.authenticate(
            self.account.secret, self.account.public_key, ring, transcript)

        payload = (
            proto.message_header(proto.MSG_AUTH_R, self.our_instance_tag,
                                 self.their_instance_tag)
            + our_profile
            + Writer().point(our_ecdh[1]).mpi(our_dh[1]).bytes()
            + sigma.serialize()
            + Writer().point(our_ecdh_first[1]).mpi(our_dh_first[1]).bytes()
        )

        # Alice's mixed secret comes from the DAKE keys; the ratchet then runs
        # on the "first" keys exchanged alongside them.
        k_ecdh = ratchet.ecdh(our_ecdh[0], Y)
        k_dh = crypto.dh_shared(our_dh[0], B)
        brace = crypto.kdf(crypto.USAGE_THIRD_BRACE_KEY,
                           crypto.dh_to_bytes(k_dh), 32)
        K = ratchet.mixed_secret(k_ecdh, brace)
        self._dake["K"] = K
        self.ssid = crypto.hwc(crypto.USAGE_SSID, K, 8)
        return self._wire(payload)

    def _receive_auth_r(self, payload, sender_tag, receiver_tag):
        result = Result()
        if self.state != STATE_WAITING_AUTH_R:
            return result
        if receiver_tag != self.our_instance_tag:
            return result

        reader = Reader(payload)
        reader.short(), reader.byte(), reader.int(), reader.int()
        their_profile = profile_mod.ClientProfile.parse(reader)
        X = reader.point()
        A = reader.mpi()
        sigma = ringsig.RingSignature.parse(reader)
        their_ecdh_first = reader.point()
        their_dh_first = reader.mpi()

        reason = their_profile.validate(sender_tag)
        if reason:
            return self._abandon_dake(
                result, "invalid client profile: %s" % reason)
        if not crypto.dh_is_valid(A) or not crypto.dh_is_valid(their_dh_first):
            return self._abandon_dake(result, "invalid DH key in Auth-R")

        self.their_instance_tag = sender_tag
        self.their_profile = their_profile
        dake = self._dake
        dake.update({
            "their_profile": their_profile.serialize(),
            "their_ecdh": X,
            "their_dh": A,
            "their_ecdh_first": their_ecdh_first,
            "their_dh_first": their_dh_first,
        })

        transcript = self._auth_transcript(
            False, dake["our_profile"], their_profile.serialize(),
            dake["our_ecdh"][1], X, dake["our_dh"][1], A)
        ring = [self.account.forging_key, their_profile.public_key,
                dake["our_ecdh"][1]]
        if not ringsig.verify(ring, sigma, transcript):
            return self._abandon_dake(result, "Auth-R authentication failed")

        result.to_send.extend(self._send_auth_i(their_profile, X, A))
        result.event("established", self.their_fingerprint())
        result.to_send.extend(self._flush_queue(result))
        return result

    def _send_auth_i(self, their_profile, X, A):
        dake = self._dake
        transcript = self._auth_transcript(
            True, dake["our_profile"], their_profile.serialize(),
            dake["our_ecdh"][1], X, dake["our_dh"][1], A)
        ring = [self.account.public_key, their_profile.forging_key, X]
        sigma = ringsig.authenticate(
            self.account.secret, self.account.public_key, ring, transcript)

        payload = (
            proto.message_header(proto.MSG_AUTH_I, self.our_instance_tag,
                                 self.their_instance_tag)
            + sigma.serialize()
        )
        wire = self._wire(payload)

        k_ecdh = ratchet.ecdh(dake["our_ecdh"][0], X)
        k_dh = crypto.dh_shared(dake["our_dh"][0], A)
        brace = crypto.kdf(crypto.USAGE_THIRD_BRACE_KEY,
                           crypto.dh_to_bytes(k_dh), 32)
        K = ratchet.mixed_secret(k_ecdh, brace)
        self.ssid = crypto.hwc(crypto.USAGE_SSID, K, 8)

        self.ratchet.init_as_bob(
            K,
            our_ecdh=dake["our_ecdh_first"],
            our_dh=dake["our_dh_first"],
            their_ecdh=dake["their_ecdh_first"],
            their_dh=dake["their_dh_first"],
        )
        self.state = STATE_ENCRYPTED
        self.last_activity = time.time()
        return wire

    def _receive_auth_i(self, payload, sender_tag, receiver_tag):
        result = Result()
        if self.state != STATE_WAITING_AUTH_I:
            return result
        if receiver_tag != self.our_instance_tag:
            return result

        reader = Reader(payload)
        reader.short(), reader.byte(), reader.int(), reader.int()
        sigma = ringsig.RingSignature.parse(reader)

        dake = self._dake
        their_profile = self.their_profile
        transcript = self._auth_transcript(
            True, dake["their_profile"], dake["our_profile"],
            dake["their_ecdh"], dake["our_ecdh"][1],
            dake["their_dh"], dake["our_dh"][1])
        ring = [their_profile.public_key, self.account.forging_key,
                dake["our_ecdh"][1]]
        if not ringsig.verify(ring, sigma, transcript):
            return self._abandon_dake(result, "Auth-I authentication failed")

        self.ratchet.init_as_alice(
            dake["K"],
            our_ecdh=dake["our_ecdh_first"],
            our_dh=dake["our_dh_first"],
            their_ecdh=dake["their_ecdh_first"],
            their_dh=dake["their_dh_first"],
        )
        self.state = STATE_ENCRYPTED
        self.last_activity = time.time()
        result.event("established", self.their_fingerprint())
        result.to_send.extend(self._flush_queue(result))
        return result

    def _flush_queue(self, result=None):
        """Send any messages the user typed before the DAKE completed."""
        wire = []
        queued, self.outgoing_queue = self.outgoing_queue, []
        for text in queued:
            wire.extend(self._encrypt(text.encode("utf-8"), []))
        if queued and result is not None:
            # Tell the UI what finally went out, so it can echo it locally.
            result.event("flushed", queued)
        return wire

    # -- data messages ------------------------------------------------------

    def _receive_data(self, payload, sender_tag, receiver_tag):
        result = Result()
        reader = Reader(payload)
        reader.short(), reader.byte(), reader.int(), reader.int()
        flags = reader.byte()
        pn = reader.int()
        ratchet_id = reader.int()
        message_id = reader.int()
        their_ecdh = reader.point()
        their_dh_raw = reader.mpi()
        ciphertext = reader.data()
        sections_end = reader.tell()
        authenticator = reader.raw(64)
        reader.data()  # revealed MAC keys; we do not verify old messages

        ignore_unreadable = bool(flags & proto.FLAG_IGNORE_UNREADABLE)

        if self.state != STATE_ENCRYPTED:
            if not ignore_unreadable:
                result.event("unreadable", "not in an encrypted conversation")
            return result
        if receiver_tag != self.our_instance_tag:
            return result

        their_dh = their_dh_raw if their_dh_raw else None
        if their_dh is not None and not crypto.dh_is_valid(their_dh):
            result.event("error", "invalid DH key in data message")
            return result

        try:
            enc_key, mac_key, extra_key, commit = self.ratchet.receive_keys(
                ratchet_id, message_id, pn, their_ecdh, their_dh)
        except ratchet.RatchetError as exc:
            if not ignore_unreadable:
                result.event("unreadable", str(exc))
            return result

        sections = payload[:sections_end]
        expected = crypto.hcmac(
            crypto.USAGE_AUTHENTICATOR, mac_key + sections, 64)
        if not crypto.constant_time_equals(expected, authenticator):
            if not ignore_unreadable:
                result.event("unreadable", "authentication failed")
            return result

        plaintext = crypto.chacha20(enc_key[:32], ciphertext)
        commit()
        self.last_activity = time.time()

        body, _, tlv_bytes = plaintext.partition(b"\x00")
        text = body.decode("utf-8", "replace")
        tlvs = proto.decode_tlvs(tlv_bytes) if tlv_bytes else []

        self._handle_tlvs(tlvs, extra_key, result)
        if text:
            result.display = text
        return result

    def _handle_tlvs(self, tlvs, extra_key, result):
        for tlv_type, value in tlvs:
            if tlv_type == proto.TLV_PADDING:
                continue
            if tlv_type == proto.TLV_DISCONNECTED:
                self._reset()
                self.state = STATE_FINISHED
                result.event("remote_ended")
            elif tlv_type == proto.TLV_EXTRA_SYMKEY:
                result.event("extra_symkey", (value[:4], extra_key))
            elif tlv_type in (proto.TLV_SMP1, proto.TLV_SMP2, proto.TLV_SMP3,
                              proto.TLV_SMP4, proto.TLV_SMP_ABORT):
                self._handle_smp(tlv_type, value, result)

    # -- SMP ----------------------------------------------------------------

    def _smp_secret(self, secret, initiator):
        our_fp = self.account.fingerprint()
        their_fp = self.their_fingerprint()
        if initiator:
            return smp.compute_secret(our_fp, their_fp, self.ssid, secret)
        return smp.compute_secret(their_fp, our_fp, self.ssid, secret)

    def start_smp(self, secret, question=b""):
        """Begin SMP authentication. Returns a Result."""
        result = Result()
        if self.state != STATE_ENCRYPTED:
            result.event("error", "SMP requires an encrypted conversation")
            return result
        if self.smp.state != smp.EXPECT1:
            result.to_send.extend(
                self._encrypt(b"", [(proto.TLV_SMP_ABORT, b"")],
                              proto.FLAG_IGNORE_UNREADABLE))
            self.smp.abort()
        payload = self.smp.start(self._smp_secret(secret, True), question)
        result.to_send.extend(
            self._encrypt(b"", [(proto.TLV_SMP1, payload)],
                          proto.FLAG_IGNORE_UNREADABLE))
        result.event("smp_started")
        return result

    def respond_smp(self, secret):
        """Answer a peer's SMP challenge."""
        result = Result()
        if self.smp.state != smp.EXPECT1 or not hasattr(self.smp, "_pending"):
            result.event("error", "no SMP request is pending")
            return result
        payload = self.smp.reply_message2(self._smp_secret(secret, False))
        result.to_send.extend(
            self._encrypt(b"", [(proto.TLV_SMP2, payload)],
                          proto.FLAG_IGNORE_UNREADABLE))
        result.event("smp_responded")
        return result

    def abort_smp(self):
        result = Result()
        self.smp.abort()
        if self.state == STATE_ENCRYPTED:
            result.to_send.extend(
                self._encrypt(b"", [(proto.TLV_SMP_ABORT, b"")],
                              proto.FLAG_IGNORE_UNREADABLE))
        result.event("smp_aborted")
        return result

    def _handle_smp(self, tlv_type, value, result):
        try:
            if tlv_type == proto.TLV_SMP_ABORT:
                self.smp.abort()
                result.event("smp_aborted")
            elif tlv_type == proto.TLV_SMP1:
                if self.smp.state != smp.EXPECT1:
                    self.smp.abort()
                question = self.smp.handle_message1(value)
                result.event("smp_question", question.decode("utf-8", "replace"))
            elif tlv_type == proto.TLV_SMP2:
                if self.smp.state != smp.EXPECT2:
                    raise smp.SMPError("unexpected SMP message 2")
                reply = self.smp.handle_message2(value)
                result.to_send.extend(
                    self._encrypt(b"", [(proto.TLV_SMP3, reply)],
                                  proto.FLAG_IGNORE_UNREADABLE))
            elif tlv_type == proto.TLV_SMP3:
                if self.smp.state != smp.EXPECT3:
                    raise smp.SMPError("unexpected SMP message 3")
                reply, outcome = self.smp.handle_message3(value)
                result.to_send.extend(
                    self._encrypt(b"", [(proto.TLV_SMP4, reply)],
                                  proto.FLAG_IGNORE_UNREADABLE))
                result.event("smp_result", outcome)
            elif tlv_type == proto.TLV_SMP4:
                if self.smp.state != smp.EXPECT4:
                    raise smp.SMPError("unexpected SMP message 4")
                outcome = self.smp.handle_message4(value)
                result.event("smp_result", outcome)
        except smp.SMPError as exc:
            self.smp.abort()
            result.event("smp_failed", str(exc))
            if self.state == STATE_ENCRYPTED:
                result.to_send.extend(
                    self._encrypt(b"", [(proto.TLV_SMP_ABORT, b"")],
                                  proto.FLAG_IGNORE_UNREADABLE))


def _padding_len(length):
    """Pad message bodies up to a multiple of 256 bytes to blur their size."""
    block = 256
    return (block - ((length + 4) % block)) % block
