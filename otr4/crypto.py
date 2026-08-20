"""OTRv4 symmetric primitives: the SHAKE-256 KDF, ChaCha20 and DH-3072."""

import hashlib
import hmac
import os
import struct

from . import ed448

# --- KDF --------------------------------------------------------------------

# Domain separation string prefixed to every KDF/HWC/HCMAC invocation.
MAGIC = b"OTRv4"

# Usage IDs (OTRv4 spec, "Key Derivation Function, Hash Function and MAC
# Function").
USAGE_FINGERPRINT = 0x00
USAGE_THIRD_BRACE_KEY = 0x01
USAGE_BRACE_KEY = 0x02
USAGE_SHARED_SECRET = 0x03
USAGE_SSID = 0x04
USAGE_AUTH_R_BOB_CLIENT_PROFILE = 0x05
USAGE_AUTH_R_ALICE_CLIENT_PROFILE = 0x06
USAGE_AUTH_R_PHI = 0x07
USAGE_AUTH_I_BOB_CLIENT_PROFILE = 0x08
USAGE_AUTH_I_ALICE_CLIENT_PROFILE = 0x09
USAGE_AUTH_I_PHI = 0x0A
USAGE_FIRST_ROOT_KEY = 0x0B
USAGE_TMP_KEY = 0x0C
USAGE_AUTH_MAC_KEY = 0x0D
USAGE_NON_INT_AUTH_BOB_CLIENT_PROFILE = 0x0E
USAGE_NON_INT_AUTH_ALICE_CLIENT_PROFILE = 0x0F
USAGE_NON_INT_AUTH_PHI = 0x10
USAGE_AUTH_MAC = 0x11
USAGE_ROOT_KEY = 0x12
USAGE_CHAIN_KEY = 0x13
USAGE_NEXT_CHAIN_KEY = 0x14
USAGE_MESSAGE_KEY = 0x15
USAGE_MAC_KEY = 0x16
USAGE_EXTRA_SYMM_KEY = 0x17
USAGE_AUTHENTICATOR = 0x18
USAGE_SMP_SECRET = 0x19
USAGE_AUTH = 0x1A


def kdf(usage_id, data, size):
    """KDF(usage_ID || values, size) = SHAKE-256("OTRv4" || usage_ID || values)."""
    h = hashlib.shake_256()
    h.update(MAGIC)
    h.update(bytes([usage_id]))
    h.update(data)
    return h.digest(size)


# The spec names three functions with identical definitions; keep the names so
# the code reads like the specification.
hwc = kdf
hcmac = kdf


def hash_to_scalar(usage_id, data):
    """HashToScalar: a 57-byte KDF output interpreted as a little-endian scalar."""
    return int.from_bytes(kdf(usage_id, data, 57), "little") % ed448.q


def constant_time_equals(a, b):
    return hmac.compare_digest(a, b)


# --- ChaCha20 ---------------------------------------------------------------

_SIGMA = b"expand 32-byte k"


def _rotl32(v, n):
    return ((v << n) & 0xFFFFFFFF) | (v >> (32 - n))


def _chacha20_block(key, counter, nonce):
    state = list(struct.unpack("<4I", _SIGMA))
    state += list(struct.unpack("<8I", key))
    state.append(counter & 0xFFFFFFFF)
    state += list(struct.unpack("<3I", nonce))
    working = list(state)

    for _ in range(10):
        for a, b, c, dd in (
            (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
            (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),
        ):
            working[a] = (working[a] + working[b]) & 0xFFFFFFFF
            working[dd] = _rotl32(working[dd] ^ working[a], 16)
            working[c] = (working[c] + working[dd]) & 0xFFFFFFFF
            working[b] = _rotl32(working[b] ^ working[c], 12)
            working[a] = (working[a] + working[b]) & 0xFFFFFFFF
            working[dd] = _rotl32(working[dd] ^ working[a], 8)
            working[c] = (working[c] + working[dd]) & 0xFFFFFFFF
            working[b] = _rotl32(working[b] ^ working[c], 7)

    out = [(working[i] + state[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out)


def chacha20(key, data, nonce=b"\x00" * 12, counter=0):
    """ChaCha20 (RFC 8439) keystream XOR. Encryption and decryption are the same."""
    if len(key) != 32:
        raise ValueError("ChaCha20 key must be 32 bytes")
    if len(nonce) != 12:
        raise ValueError("ChaCha20 nonce must be 12 bytes")
    out = bytearray(len(data))
    for offset in range(0, len(data), 64):
        block = _chacha20_block(key, counter + offset // 64, nonce)
        chunk = data[offset:offset + 64]
        for i, byte in enumerate(chunk):
            out[offset + i] = byte ^ block[i]
    return bytes(out)


# --- DH-3072 (RFC 3526 group 15) --------------------------------------------

DH_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64"
    "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B"
    "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31"
    "43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
    16,
)
DH_G = 2
DH_Q = (DH_P - 1) // 2
DH_BYTES = 384


def dh_keypair():
    """Generate a DH-3072 keypair; the secret is 80 random bytes per the spec."""
    secret = int.from_bytes(os.urandom(80), "big")
    return secret, pow(DH_G, secret, DH_P)


def dh_shared(secret, their_public):
    return pow(their_public, secret, DH_P)


def dh_is_valid(value):
    """Verify an integer is a valid element of the DH group."""
    if not isinstance(value, int):
        return False
    if value < DH_G or value > DH_P - DH_G:
        return False
    return pow(value, DH_Q, DH_P) == 1


def dh_to_bytes(value):
    """Serialize a DH value as a big-endian unsigned integer (minimal length)."""
    length = (value.bit_length() + 7) // 8
    return value.to_bytes(length, "big")
