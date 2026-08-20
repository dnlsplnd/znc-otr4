# znc-otr4

OTRv4 end-to-end encryption for [ZNC](https://znc.in), implemented in pure
Python with no external dependencies beyond `znc-modpython`.

It gives you deniable, forward-secret private messages with SMP-based peer
verification, from **any** client you attach to your bouncer — including
mobile clients that have never heard of OTR.

## Read this first: where the plaintext is

This module holds the OTR conversation on the **bouncer** side. Ciphertext
travels between ZNC and your peer; the hop between your IRC client and ZNC
carries plaintext.

```
  your client  <--- plaintext --->  ZNC + otr4  <--- OTRv4 ciphertext --->  peer
               (protect with TLS)   (sees everything)
```

That arrangement is forced: a bouncer that could not read your messages could
not encrypt them for you either. What follows from it:

* **ZNC sees every message in the clear.** The machine running ZNC is part of
  your trusted base. Anyone with root there, or with a copy of your ZNC data
  directory, can read your conversations and steal your long-term key.
* **Turn on ZNC's TLS.** Without it the "encrypted" conversation crosses the
  client-to-ZNC hop in the clear, which is usually the hop over the internet.
* **Your key material lives on the server**, in
  `~/.znc/moddata/otr4/<user>/<network>/keys.json`, mode 0600. Back it up
  like a private key, because that is what it is.
* **Playback buffers and logs contain plaintext.** That is the feature —
  scrollback works — but it is also an exposure. Consider ZNC's `nobuffer`
  or a short buffer size for sensitive conversations.

If you want the endpoint itself to hold the keys, use an OTR plugin in your
client instead. The sibling project `hexchat-otr4` does exactly that and
shares this protocol implementation byte for byte; the two interoperate.

## Requirements

* ZNC 1.8 or newer with `modpython` (Fedora: `znc znc-modpython`)
* Python 3.7+

The protocol is implemented from scratch in Python — there is no dependency on
`libotr` (which is OTRv3 only) or `libotr-ng` (which is unpackaged nearly
everywhere).

## Install

```sh
./install.sh                 # copies otr4/ into ~/.znc/modules/
```

Then, in your IRC client:

```
/msg *status LoadMod modpython
/znc LoadMod otr4                 # loads it on the current network
/msg *otr4 help
```

`otr4` is a **network** module: keys and fingerprints are scoped to one
network, which is what OTR's identity model assumes.

## Use

Everything happens through `/msg *otr4 <command>`. Status output arrives in the
`*otr4` query window — a bouncer has no safe way to write into your
conversation with a peer, since anything it put there would be
indistinguishable from something the peer said.

```
start [nick]              request an encrypted conversation
finish [nick]             end the encrypted conversation
status [nick]             show the state of a conversation
auth [nick] <secret>      verify a peer with a shared secret (SMP)
ask [nick] <question>|<secret>   same, but send a question first
respond [nick] <secret>   answer a peer's authentication request
authabort [nick]          abort authentication
trust [nick]              mark the current fingerprint as verified
distrust [nick]           revoke that verification
forget [nick]             forget a stored fingerprint
fingerprint [nick]        show your fingerprint, or a peer's
fingerprints              list all stored fingerprints
policy <manual|opportunistic|always|never> [nick]
keygen                    generate a new long-term key
```

`[nick]` defaults to the peer you last had an encrypted conversation with, so
in practice you type `/msg *otr4 start bob` once and then `auth`, `status` and
the rest without repeating the nick.

A typical session:

```
/msg *otr4 start bob
        [bob] OTRv4 conversation established (UNVERIFIED).
        [bob] New fingerprint:
        [bob]   C53EDD36 A0B45018 ...
/msg *otr4 auth bob the-thing-we-agreed-on
        [bob] Authentication with bob SUCCEEDED.
```

From here, everything you type in your query with `bob` is encrypted, from
every client you attach.

### Policies

| policy | behaviour |
| --- | --- |
| `manual` (default) | encrypt only after `start` |
| `opportunistic` | advertise OTR with whitespace tags; encrypt if the peer supports it |
| `always` | never send plaintext; queue messages until encryption is up |
| `never` | leave this peer alone entirely |

Set them per network (`policy always`) or per peer (`policy always bob`).

## Notes on behaviour worth knowing

**Messages are padded, so they fragment.** OTRv4 pads every message body to a
multiple of 256 bytes to blur its length, so even "hi" becomes about three IRC
lines. ZNC sends a short burst and then throttles to roughly one line per
second, which lags a busy conversation. The module says so once, and
`/msg *status SetFloodRate 0.3` on the network fixes it.

**The outgoing path fails closed.** If anything throws while encrypting, the
message is dropped and you are told, rather than being sent in the clear. The
incoming path fails open — the worst case there is that you see an unreadable
blob, and losing the message would be worse.

**Sessions follow a renamed peer.** OTR authenticates the long-term key, not
the nick, so a `NICK` change carries the session with it. A `QUIT` closes it.

**Idle sessions expire** after two hours and their keys are discarded.

**Your other clients see what you send.** ZNC normally relays your own query
messages to your other attached clients that asked for `self-message`; since
this module replaces the outgoing line with ciphertext, it performs that relay
itself, with the plaintext.

## Layout, and why it is flat

```
otr4/
  __init__.py     the ZNC module: hooks, commands, presentation
  session.py      the OTRv4 state machine        \
  ratchet.py      double ratchet                  |
  proto.py        wire format and fragmentation   |  shared verbatim with
  profile.py      client profiles                 |  hexchat-otr4, where they
  ringsig.py      ring signatures (RSig)          |  live in otr4lib/
  smp.py          socialist millionaires          |
  crypto.py       KDFs, key derivation            |
  ed448.py        Ed448-Goldilocks arithmetic    /
```

The protocol modules sit flat next to `__init__.py` rather than in a nested
`otr4lib/` package, and that is not cosmetic. ZNC's modpython does not put a
module's directory on `sys.path`; it imports modules as `znc_modules.<name>`
through its own meta path finder. That finder resolves a package's submodules
against the **top-level** module's directory — it indexes `parts[1]` and never
the immediate parent — so `znc_modules.otr4.otr4lib.crypto` looks for
`otr4/crypto.py`, does not find it, and fails. A module may be a package with
submodules directly inside it; a package nested one level deeper cannot be
imported at all.

Because the shared files already use relative imports (`from . import crypto`),
copying them flat needs no edits: `sync-lib.sh` refreshes them from
`hexchat-otr4` byte for byte. `tests/test_loader.py` runs ZNC's own finder —
the real code, lifted out of the installed `znc.py` — to keep this from
regressing.

## Tests

```sh
python3 -m unittest discover -s tests -t .
```

The behavioural tests run two copies of the module against each other through a
fake ZNC, and use the wire as the oracle: any test that claims a message was
encrypted asserts the plaintext does not appear in what was handed to `PutIRC`.
The loader test needs `znc-modpython` installed, or `ZNC_MODPYTHON_PY` pointing
at its `znc.py`; it skips otherwise.

## Interoperability

The two points the OTRv4 draft leaves to the implementer are fixed the same way
here as in `hexchat-otr4`, and are documented at the top of `otr4/session.py`:
`phi` is built from both instance tags, the four first ratchet keys and the two
`network/nick` identifiers in a canonical order, and DH values inside hashed
transcripts carry their MPI length prefix. Two implementations that disagree on
these will complete a handshake and then fail to exchange messages.

## Licence

Same terms as `hexchat-otr4`.
