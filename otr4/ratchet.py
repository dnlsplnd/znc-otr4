"""The OTRv4 double ratchet: root keys, chain keys and the DH brace key.

OTRv4 layers a 3072-bit DH "brace key" onto the Signal double ratchet so that
transcripts stay protected if elliptic curve cryptography is ever broken. A
fresh DH key is exchanged on every third ratchet; in between, the brace key is
advanced by hashing it forward.

Ratchet numbering
-----------------
The published draft is internally inconsistent about how the ratchet id `i`
advances (the sender's rotation never increments it, and the receiver resets it
to zero, which would make ids collide). This module uses the coherent reading
that keeps both sides in step:

  * ratchet ids form one alternating sequence 0, 1, 2, ... across directions;
  * a sending ratchet uses `next_send_id`, exchanges a fresh DH key when that
    id is divisible by three, then advances `next_send_id`;
  * a receiving ratchet with id `r` exchanges a fresh DH key when `r % 3 == 0`
    and sets `next_send_id = max(next_send_id, r + 1)`.

Both parties therefore make the same DH-versus-hash decision for any given
ratchet, which is the property the brace key actually depends on.

No ratchet may be skipped: each one publishes its ECDH and DH keys on its
first message, and the next ratchet chains off them, so a ratchet that sends
nothing leaves the peer unable to follow any that come after it.  Rotations
therefore happen only in `prepare_send`, and only for a chain that has
already carried a message.
"""

from . import crypto, ed448

# Limits recommended by the spec's "Deletion of Stored Message Keys" section.
MAX_SKIP = 100
MAX_STORED_KEYS = 1000


class RatchetError(Exception):
    """Raised when a ratchet operation cannot be completed."""


def mixed_secret(k_ecdh_point, brace_key):
    """K = KDF(usage_shared_secret || K_ecdh || brace_key, 64)."""
    return crypto.kdf(crypto.USAGE_SHARED_SECRET,
                      k_ecdh_point.encode() + brace_key, 64)


def derive_ratchet_keys(prev_root_key, K):
    """Return (curr_root_key, chain_key) for a new ratchet."""
    root = crypto.kdf(crypto.USAGE_ROOT_KEY, prev_root_key + K, 64)
    chain = crypto.kdf(crypto.USAGE_CHAIN_KEY, prev_root_key + K, 64)
    return root, chain


def derive_enc_mac_keys(chain_key):
    """Return (MKenc, MKmac) for a chain key."""
    enc = crypto.kdf(crypto.USAGE_MESSAGE_KEY, chain_key, 64)
    mac = crypto.kdf(crypto.USAGE_MAC_KEY, enc, 64)
    return enc, mac


def next_chain_key(chain_key):
    return crypto.kdf(crypto.USAGE_NEXT_CHAIN_KEY, chain_key, 64)


def extra_symmetric_key(chain_key):
    return crypto.kdf(crypto.USAGE_EXTRA_SYMM_KEY, b"\xff" + chain_key, 64)


def ecdh(secret, their_public):
    """ECDH with the contributory-behaviour check the spec requires."""
    shared = their_public * secret
    if shared.is_identity():
        raise RatchetError("ECDH produced the identity element")
    return shared


class DoubleRatchet:
    """Key state for one OTRv4 conversation."""

    def __init__(self):
        self.root_key = None
        self.chain_key_s = None
        self.chain_key_r = None

        self.send_ratchet_id = 0      # id of the current sending chain
        self.next_send_id = 0         # id to use for the next sending ratchet
        self.recv_ratchet_id = -1     # id of the current receiving chain
        self.j = 0                    # next sending message id
        self.k = 0                    # next receiving message id
        self.pn = 0                   # messages in our previous sending chain
        self.max_remote_i_seen = -1

        self.our_ecdh = (None, None)  # (secret scalar, public Point)
        self.their_ecdh = None
        self.our_dh = (None, None)    # (secret int, public int)
        self.their_dh = None
        self.brace_key = None

        # Set when our sending chain came from a fresh DH exchange and the
        # public keys still need to be advertised to the peer.
        self.send_dh_pending = False
        self.sending_ready = False
        self.need_ratchet = False     # a message arrived since we last sent

        self.skipped = {}             # (ecdh_pub_bytes, k) -> (MKenc, extra)
        self.mac_keys_to_reveal = []

    # -- DAKE initialization -----------------------------------------------

    def _first_brace(self, k_dh):
        return crypto.kdf(crypto.USAGE_THIRD_BRACE_KEY,
                          crypto.dh_to_bytes(k_dh), 32)

    def init_as_bob(self, K, our_ecdh, our_dh, their_ecdh, their_dh):
        """Initialize after sending Auth-I.

        Derives the receiving chain from the exchanged "first" keys, then
        immediately ratchets forward into a sending chain with fresh keys.
        """
        prev_root = crypto.kdf(crypto.USAGE_FIRST_ROOT_KEY, K, 64)
        self.our_ecdh, self.their_ecdh = our_ecdh, their_ecdh
        self.our_dh, self.their_dh = our_dh, their_dh

        # Receiving chain (ratchet 0, the peer's first sending ratchet).
        k_ecdh = ecdh(self.our_ecdh[0], self.their_ecdh)
        k_dh = crypto.dh_shared(self.our_dh[0], self.their_dh)
        self.brace_key = self._first_brace(k_dh)
        K_recv = mixed_secret(k_ecdh, self.brace_key)
        self.root_key, self.chain_key_r = derive_ratchet_keys(prev_root, K_recv)
        self.recv_ratchet_id = 0

        # Sending chain (ratchet 0 in our direction) with fresh ECDH and DH.
        self.our_ecdh = ed448.keypair()
        self.our_dh = crypto.dh_keypair()
        k_ecdh = ecdh(self.our_ecdh[0], self.their_ecdh)
        k_dh = crypto.dh_shared(self.our_dh[0], self.their_dh)
        self.brace_key = self._first_brace(k_dh)
        K_send = mixed_secret(k_ecdh, self.brace_key)
        self.root_key, self.chain_key_s = derive_ratchet_keys(self.root_key, K_send)

        self.send_ratchet_id = 0
        self.next_send_id = 1
        self.send_dh_pending = True
        self.sending_ready = True
        self.j = self.k = self.pn = 0

    def init_as_alice(self, K, our_ecdh, our_dh, their_ecdh, their_dh):
        """Initialize after receiving and validating Auth-I."""
        prev_root = crypto.kdf(crypto.USAGE_FIRST_ROOT_KEY, K, 64)
        self.our_ecdh, self.their_ecdh = our_ecdh, their_ecdh
        self.our_dh, self.their_dh = our_dh, their_dh

        k_ecdh = ecdh(self.our_ecdh[0], self.their_ecdh)
        k_dh = crypto.dh_shared(self.our_dh[0], self.their_dh)
        self.brace_key = self._first_brace(k_dh)
        K_send = mixed_secret(k_ecdh, self.brace_key)
        self.root_key, self.chain_key_s = derive_ratchet_keys(prev_root, K_send)

        self.send_ratchet_id = 0
        self.next_send_id = 1
        self.send_dh_pending = False
        self.sending_ready = True
        self.recv_ratchet_id = -1
        self.j = self.k = self.pn = 0

    # -- sending ------------------------------------------------------------

    def _rotate_sender(self):
        """Rotate ECDH and brace keys for a new sending ratchet."""
        ratchet_id = self.next_send_id
        self.pn = self.j
        self.j = 0

        self.our_ecdh = ed448.keypair()
        k_ecdh = ecdh(self.our_ecdh[0], self.their_ecdh)

        if ratchet_id % 3 == 0:
            self.our_dh = crypto.dh_keypair()
            k_dh = crypto.dh_shared(self.our_dh[0], self.their_dh)
            self.brace_key = self._first_brace(k_dh)
            self.send_dh_pending = True
        else:
            self.brace_key = crypto.kdf(crypto.USAGE_BRACE_KEY, self.brace_key, 32)
            self.send_dh_pending = False

        K = mixed_secret(k_ecdh, self.brace_key)
        self.root_key, self.chain_key_s = derive_ratchet_keys(self.root_key, K)
        self.send_ratchet_id = ratchet_id
        self.next_send_id = ratchet_id + 1
        self.sending_ready = True

    def prepare_send(self):
        """Advance the sending chain and return the material for one message.

        Returns a dict with the header fields to place in the data message and
        the keys used to protect it.
        """
        if not self.sending_ready:
            raise RatchetError("sending chain is not initialized")
        if self.need_ratchet:
            # Only a sending ratchet we have actually sent in may be rotated
            # away.  A ratchet's public keys reach the peer on its first
            # message, so rotating an unused one buries them: the peer never
            # learns the ECDH and DH keys that ratchet contributed, and every
            # later ratchet -- which chains off them -- is undecryptable to
            # them forever.  The one that starts out unused is the sending
            # chain `init_as_bob` builds, so this is exactly the case where
            # the peer speaks first and we reply.
            if self.j > 0:
                self._rotate_sender()
            self.need_ratchet = False

        chain_key = self.chain_key_s
        enc_key, mac_key = derive_enc_mac_keys(chain_key)
        extra = extra_symmetric_key(chain_key)
        self.chain_key_s = next_chain_key(chain_key)

        message = {
            "ratchet_id": self.send_ratchet_id,
            "message_id": self.j,
            "pn": self.pn,
            "ecdh_public": self.our_ecdh[1],
            "dh_public": self.our_dh[1] if self.send_dh_pending else None,
            "enc_key": enc_key,
            "mac_key": mac_key,
            "extra_key": extra,
        }
        self.j += 1
        return message

    def take_mac_keys_to_reveal(self):
        """Return and clear the MAC keys to attach to the next message."""
        revealed = b"".join(self.mac_keys_to_reveal)
        self.mac_keys_to_reveal = []
        return revealed

    # -- receiving ----------------------------------------------------------

    def _store_skipped(self, until):
        """Store message keys for messages we have not received yet."""
        if self.chain_key_r is None:
            return
        if self.k + MAX_SKIP < until:
            raise RatchetError("too many skipped messages")
        if len(self.skipped) + (until - self.k) > MAX_STORED_KEYS:
            raise RatchetError("too many stored message keys")
        key_id = self.their_ecdh.encode()
        while self.k < until:
            enc_key = crypto.kdf(crypto.USAGE_MESSAGE_KEY, self.chain_key_r, 64)
            extra = extra_symmetric_key(self.chain_key_r)
            self.skipped[(key_id, self.k)] = (enc_key, extra)
            self.chain_key_r = next_chain_key(self.chain_key_r)
            self.k += 1

    def _rotate_receiver(self, ratchet_id, their_ecdh, their_dh):
        """Rotate ECDH and brace keys for a new receiving ratchet."""
        self.their_ecdh = their_ecdh
        k_ecdh = ecdh(self.our_ecdh[0], self.their_ecdh)

        if ratchet_id % 3 == 0:
            if their_dh is None:
                raise RatchetError("ratchet %d requires a DH key" % ratchet_id)
            self.their_dh = their_dh
            k_dh = crypto.dh_shared(self.our_dh[0], self.their_dh)
            self.brace_key = self._first_brace(k_dh)
        else:
            self.brace_key = crypto.kdf(crypto.USAGE_BRACE_KEY, self.brace_key, 32)

        K = mixed_secret(k_ecdh, self.brace_key)
        self.root_key, self.chain_key_r = derive_ratchet_keys(self.root_key, K)
        self.recv_ratchet_id = ratchet_id
        self.k = 0
        self.next_send_id = max(self.next_send_id, ratchet_id + 1)

    def receive_keys(self, ratchet_id, message_id, pn, their_ecdh, their_dh):
        """Return (MKenc, MKmac, extra_key, commit) for an incoming message.

        `commit` is a callable that advances the receiving state; it must be
        invoked only after the MAC has been verified and the message decrypted,
        so that a forged message leaves no trace in the ratchet state.
        """
        ecdh_bytes = their_ecdh.encode()

        # 1. A message key we stored earlier for a skipped message.
        stored = self.skipped.get((ecdh_bytes, message_id))
        if stored is not None:
            enc_key, extra = stored
            mac_key = crypto.kdf(crypto.USAGE_MAC_KEY, enc_key, 64)

            def commit_skipped():
                del self.skipped[(ecdh_bytes, message_id)]
                self.mac_keys_to_reveal.append(mac_key)

            return enc_key, mac_key, extra, commit_skipped

        same_ratchet = (
            self.their_ecdh is not None and their_ecdh == self.their_ecdh
        )

        if same_ratchet:
            if message_id < self.k:
                raise RatchetError("duplicate message")
            if self.chain_key_r is None:
                raise RatchetError("no receiving chain key")
            # Derive forward to the requested message, storing skipped keys.
            if self.k + MAX_SKIP < message_id:
                raise RatchetError("too many skipped messages")
            pending_skips = []
            chain_key = self.chain_key_r
            index = self.k
            while index < message_id:
                pending_skips.append((
                    (ecdh_bytes, index),
                    (crypto.kdf(crypto.USAGE_MESSAGE_KEY, chain_key, 64),
                     extra_symmetric_key(chain_key)),
                ))
                chain_key = next_chain_key(chain_key)
                index += 1

            enc_key, mac_key = derive_enc_mac_keys(chain_key)
            extra = extra_symmetric_key(chain_key)
            following = next_chain_key(chain_key)

            def commit_same():
                if len(self.skipped) + len(pending_skips) > MAX_STORED_KEYS:
                    raise RatchetError("too many stored message keys")
                self.skipped.update(pending_skips)
                self.chain_key_r = following
                self.k = message_id + 1
                self.max_remote_i_seen = max(self.max_remote_i_seen, ratchet_id)
                self.mac_keys_to_reveal.append(mac_key)
                self.need_ratchet = True

            return enc_key, mac_key, extra, commit_same

        # 2. A new ratchet. Work on a copy of the state so that a failed
        #    verification leaves the live ratchet untouched.
        if ratchet_id <= self.max_remote_i_seen:
            raise RatchetError("message from a past ratchet")

        probe = self._clone()
        probe._store_skipped(pn)
        probe._rotate_receiver(ratchet_id, their_ecdh, their_dh)
        if probe.k + MAX_SKIP < message_id:
            raise RatchetError("too many skipped messages")
        chain_key = probe.chain_key_r
        pending_skips = []
        index = 0
        while index < message_id:
            pending_skips.append((
                (ecdh_bytes, index),
                (crypto.kdf(crypto.USAGE_MESSAGE_KEY, chain_key, 64),
                 extra_symmetric_key(chain_key)),
            ))
            chain_key = next_chain_key(chain_key)
            index += 1

        enc_key, mac_key = derive_enc_mac_keys(chain_key)
        extra = extra_symmetric_key(chain_key)
        following = next_chain_key(chain_key)

        def commit_new():
            self._store_skipped(pn)
            self._rotate_receiver(ratchet_id, their_ecdh, their_dh)
            self.skipped.update(pending_skips)
            self.chain_key_r = following
            self.k = message_id + 1
            self.max_remote_i_seen = max(self.max_remote_i_seen, ratchet_id)
            self.mac_keys_to_reveal.append(mac_key)
            self.need_ratchet = True

        return enc_key, mac_key, extra, commit_new

    def _clone(self):
        """A shallow copy sufficient for trial decryption."""
        copy = DoubleRatchet()
        copy.__dict__.update(self.__dict__)
        copy.skipped = dict(self.skipped)
        copy.mac_keys_to_reveal = list(self.mac_keys_to_reveal)
        return copy

    def reveal_all_skipped_macs(self):
        """Derive MAC keys for every stored message key, for session teardown."""
        for enc_key, _extra in self.skipped.values():
            self.mac_keys_to_reveal.append(
                crypto.kdf(crypto.USAGE_MAC_KEY, enc_key, 64))
        self.skipped.clear()

    def wipe(self):
        """Drop all key material."""
        self.root_key = self.chain_key_s = self.chain_key_r = None
        self.brace_key = None
        self.our_ecdh = (None, None)
        self.our_dh = (None, None)
        self.their_ecdh = self.their_dh = None
        self.skipped.clear()
        self.mac_keys_to_reveal = []
        self.sending_ready = False
