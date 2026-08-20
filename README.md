# znc-otr4

**OTRv4 end-to-end encryption for [ZNC](https://znc.in).**

Pure Python, no dependencies beyond `znc-modpython`. Gives you deniable,
forward-secret private messages with SMP peer verification — from *every*
client you attach to your bouncer, including mobile clients that have never
heard of OTR.

```
/msg *otr4 start bob
        [bob] Starting OTRv4 conversation...
        [bob] OTRv4 conversation established (UNVERIFIED).
        [bob] New fingerprint:
        [bob]   C53EDD36 A0B45018 04EAD5DB A1EC15B1 6B7CB8FD ...
/msg *otr4 auth bob the-thing-we-agreed-on-in-person
        [bob] Authenticating bob...
        [bob] Authentication SUCCEEDED. This conversation is verified.
```

---

## Contents

- [Read this first: where the plaintext is](#read-this-first-where-the-plaintext-is)
- [Status](#status)
- [Requirements](#requirements)
- [Install](#install)
- [Getting started](#getting-started)
- [Command reference](#command-reference)
- [Policies](#policies)
- [Verifying a peer](#verifying-a-peer)
- [What the protocol does](#what-the-protocol-does)
- [Behaviour worth knowing](#behaviour-worth-knowing)
- [Where your data lives](#where-your-data-lives)
- [Layout, and why it is flat](#layout-and-why-it-is-flat)
- [Development](#development)
- [Interoperability](#interoperability)
- [Troubleshooting](#troubleshooting)

---

## Read this first: where the plaintext is

This module holds the OTR conversation on the **bouncer** side. Ciphertext
travels between ZNC and your peer; the hop between your IRC client and ZNC
carries plaintext.

```
   your client  <--- plaintext --->  ZNC + otr4  <--- OTRv4 ciphertext --->  peer
                (protect with TLS)   (sees everything)
```

That arrangement is forced, not a shortcut: a bouncer that could not read your
messages could not encrypt them for you either. What follows from it:

* **ZNC sees every message in the clear.** The machine running ZNC is part of
  your trusted base. Anyone with root there, or with a copy of your ZNC data
  directory, can read your conversations and steal your long-term key.
* **Turn on ZNC's TLS.** Without it, the "encrypted" conversation crosses the
  client-to-ZNC hop in the clear — usually the hop that actually goes over the
  internet.
* **Your key material lives on the server.** Back it up like a private key,
  because that is what it is.
* **Playback buffers and logs contain plaintext.** That is the feature —
  scrollback works, unlike with a client-side OTR plugin — but it is also an
  exposure. Consider ZNC's `nobuffer` module or a short buffer size for
  sensitive conversations, and remember that `log` writes plaintext to disk.

**What you get in exchange:** OTR from clients that cannot do it themselves,
one identity across all your devices, working scrollback, and no per-client
setup.

**If you need the endpoint itself to hold the keys**, use a client-side OTR
plugin instead. The sibling project `hexchat-otr4` does exactly that and shares
this protocol implementation byte for byte; the two interoperate.

## Status

Working and tested, but understand what it is:

* **The protocol implementation has not been independently audited.** It is a
  from-scratch implementation of the OTRv4 draft specification, written because
  `libotr` is OTRv3-only and `libotr-ng` is unpackaged nearly everywhere. It is
  covered by a substantial test suite, including tests that use the wire as the
  oracle, but that is not the same thing as review by a cryptographer.
* **OTRv4 itself is a draft specification.** Two of the points it leaves to the
  implementer are fixed here by choice — see [Interoperability](#interoperability).
* **There is no OTRv3 fallback.** This speaks version 4 and nothing else, so it
  will not talk to Pidgin-otr, irssi-otr or any other OTRv3 client. Both ends
  need an OTRv4 implementation.
* Ed448 arithmetic is implemented in Python with constant-time-ish helpers, but
  a pure-Python implementation cannot make hard guarantees about timing side
  channels. This is not the right tool for an adversary who can measure your
  server's CPU.

## Requirements

* ZNC 1.8 or newer with `modpython`
* Python 3.7 or newer

Most distributions ship `modpython` as a separate package from `znc` itself;
on Fedora that is:

```sh
dnf install znc znc-modpython
```

Check your own package manager for the equivalent — the module needs
`modpython` present, however your distribution spells it.

No `libotr`, no `libotr-ng`, no `cryptography`, no build step. Everything
including Ed448-Goldilocks arithmetic is in the standard library plus this
repository.

## Install

```sh
git clone https://github.com/dnlsplnd/znc-otr4
cd znc-otr4
./install.sh
```

`install.sh` copies the `otr4/` directory into `~/.znc/modules/`. Set `ZNC_DIR`
if your ZNC data directory is elsewhere. To install by hand, that copy *is* the
whole installation:

```sh
cp -r otr4 ~/.znc/modules/
```

Then, from your IRC client:

```
/msg *status LoadMod modpython      # once per ZNC instance
/znc LoadMod otr4                   # loads it on the current network
/msg *otr4 help
```

`otr4` is a **network** module: keys and fingerprints are scoped to a single
network, which is what OTR's identity model assumes. Load it separately on each
network where you want it. To have it load automatically on restart, ZNC saves
loaded modules to its config on shutdown, or you can add it under the network's
section in `znc.conf`.

To upgrade, re-run `./install.sh` and then `/msg *status UpdateMod otr4`.

## Getting started

**1. Start a conversation.** Both sides need OTRv4. Either side can initiate:

```
/msg *otr4 start bob
```

Everything from here happens in your normal query window with `bob`; only the
module's own status output appears in `*otr4`.

**2. Check what you got.**

```
/msg *otr4 status bob
        bob: state encrypted, policy manual.
          peer fingerprint (UNVERIFIED):
            C53EDD36 A0B45018 04EAD5DB A1EC15B1 ...
          secure session id: 1a2b3c4d 5e6f7a8b
```

Encrypted but *unverified* means the conversation is private from passive
eavesdroppers, but you have no proof of who is on the other end. Anyone who can
intercept your connection could have completed the handshake in Bob's place.

**3. Verify who you are talking to** — see [Verifying a peer](#verifying-a-peer).

**4. Talk.** Nothing special: type in the query window as usual, from any
client. Everything is encrypted until you `finish` or the session expires.

## Command reference

All commands go to the module as a private message: `/msg *otr4 <command>`.
You can also open a query with `*otr4` and type commands into it directly,
which is usually more comfortable.

`[nick]` is optional and defaults to the peer you last had an encrypted
conversation with on this network — so in practice you name the nick once and
then omit it.

### Conversations

| Command | Effect |
| --- | --- |
| `start [nick]` | Request an encrypted conversation. |
| `finish [nick]` | End it, and tell the peer. Their client will refuse to send further messages until they restart. |
| `status [nick]` | State, policy, peer fingerprint and secure session id. |

### Verification

| Command | Effect |
| --- | --- |
| `auth [nick] <secret>` | Verify the peer with a shared secret, via SMP. |
| `ask [nick] <question>\|<secret>` | Same, but sends a question first so they know what to answer. |
| `respond [nick] <secret>` | Answer a peer's authentication request. |
| `authabort [nick]` | Abort an authentication in progress. |
| `trust [nick]` | Mark the current fingerprint verified, after comparing it out of band. |
| `distrust [nick]` | Revoke that verification. |

### Keys and fingerprints

| Command | Effect |
| --- | --- |
| `fingerprint [nick]` | Show your fingerprint on this network, and the peer's. |
| `fingerprints` | List every fingerprint stored for this network. |
| `forget [nick]` | Forget a stored fingerprint and end any live session. |
| `keygen` | Generate a new long-term key. Ends all sessions and invalidates every verification anyone has of you. |

### Configuration

| Command | Effect |
| --- | --- |
| `policy <policy> [nick]` | Set the policy for the network, or for one peer. |
| `network [name\|auto]` | Show or override the network name used in handshakes. Both ends must derive the same one. |
| `help` | The command list. |
| `version` | Module version. |

## Policies

| Policy | Behaviour |
| --- | --- |
| `manual` *(default)* | Plaintext until you run `start`. |
| `opportunistic` | Advertise OTR with an invisible whitespace tag on outgoing messages; encryption starts automatically if the peer's client notices. |
| `always` | Never send plaintext to this peer. Messages typed before encryption is up are queued and delivered once it is, not sent in the clear. |
| `never` | Ignore this peer entirely — no interception, no whitespace tags. |

```
/msg *otr4 policy opportunistic          # for this whole network
/msg *otr4 policy always bob             # for one peer
/msg *otr4 policy                        # show the current network policy
```

Per-peer settings win over per-network ones. `always` is the right choice for
someone you always want encryption with; it converts a silent failure (a
message you thought was encrypted going out in the clear) into a visible one.

## Verifying a peer

An established session is private but anonymous until you verify it. There are
two ways, and they are equally strong.

### Shared secret (SMP)

The socialist millionaires' protocol lets you both prove you know the same
secret without either of you revealing it — so a wrong guess by an impostor
tells them nothing.

```
you:  /msg *otr4 auth bob that-pub-in-camden
bob:  /msg *otr4 respond alice that-pub-in-camden
        [bob] Authentication SUCCEEDED. This conversation is verified.
```

If they need a prompt, send the question with the secret:

```
/msg *otr4 ask bob Where did we meet?|that-pub-in-camden
```

The secret must be something an impostor could not guess or look up, and it
must be agreed **out of band** — in person, over the phone, anywhere but the
channel you are trying to verify. Case and surrounding whitespace matter.

A failure means the secrets did not match, *or* someone is sitting in the
middle. Treat it as the second until you have ruled out the first.

### Comparing fingerprints

```
/msg *otr4 fingerprint bob
```

Read both fingerprints to each other over a channel you already trust, then:

```
/msg *otr4 trust bob
```

Verification is remembered across restarts and tied to that specific key. If
the peer's fingerprint ever changes, the stored trust is dropped rather than
silently inherited, and you are told the fingerprint is new — which is exactly
the moment to ask them whether they really did regenerate their key.

## What the protocol does

OTRv4 is a substantial revision of OTR, not a version bump.

* **Long-term identity** is an Ed448-Goldilocks keypair plus a *forging key*,
  published in a signed, expiring **client profile**. Your fingerprint covers
  both keys.
* **The handshake (DAKE)** is a three-message interactive exchange — Identity,
  Auth-R, Auth-I — authenticated with a **ring signature**. A ring signature
  proves the message came from someone in a small set of keys without saying
  who, which is what gives OTRv4 its *offline deniability*: a transcript does
  not prove you participated, because your peer could have forged it alone.
* **Message keys come from a double ratchet** — the Signal construction — with
  a 3072-bit Diffie-Hellman **brace key** mixed in on every third ratchet. The
  ECDH ratchet gives fast forward secrecy; the periodic DH keeps a future
  quantum adversary from unwinding the whole conversation from one broken
  ECDH exchange.
* **Messages are encrypted with ChaCha20** and authenticated, with all key
  derivation through **SHAKE-256** under distinct usage identifiers so no two
  contexts can ever derive the same key.
* **Message bodies are padded** to a multiple of 256 bytes to blur their
  length.
* **Verification is SMP** over Ed448.

Practically: an attacker recording your traffic cannot read it; if they later
steal your long-term key they still cannot read what they recorded; and neither
of you can prove to a third party what the other said.

## Behaviour worth knowing

**Messages are padded, so they fragment.** Padding to 256-byte blocks means
even `hi` becomes about three IRC lines. ZNC sends a short burst and then
throttles to roughly one line per second, which lags a busy conversation. The
module tells you once, and

```
/msg *status SetFloodRate 0.3
```

on the network fixes it. (This is the ZNC analogue of HexChat's `net_throttle`.)

**The outgoing path fails closed.** If anything throws while encrypting, the
message is dropped and you are told — never quietly sent in the clear. The
incoming path deliberately fails *open*, because the worst case there is that
you see an unreadable blob, and silently losing a message would be worse.

**Sessions follow a renamed peer.** OTR authenticates the long-term key, not
the nick, so a `NICK` change carries an established session with it and you
are told. A `QUIT` closes the session.

**A handshake, though, cannot survive a rename** — both nicks are bound into
its transcript, so if either side changes nick mid-handshake it can no longer
authenticate. Changing your own nick while one is in flight abandons it with
an explanation, rather than leaving you to meet the failure later.

**A handshake that cannot finish is abandoned, not left in place.** While one
is in flight, outgoing messages are queued rather than sent in the clear —
which is right, but it means a handshake that never completes would quietly
swallow everything you type. Failed and unanswered handshakes are therefore
reset (after two minutes for one that simply goes unanswered), and you are
told which messages never went out so you can send them again. `finish` clears
a stuck handshake at any time.

**Idle sessions expire** after two hours, and their keys are discarded.

**Your other clients see what you send.** ZNC normally relays your own query
messages to your other attached clients that asked for the `self-message`
capability. Because this module replaces the outgoing line with ciphertext, it
performs that relay itself, with the plaintext.

**Channels are never touched.** OTR is a two-party protocol; channel messages
pass through untouched.

**Status output goes to the `*otr4` window,** not into your conversation. A
bouncer has no safe way to write into a query with a peer: anything it put
there would be indistinguishable from something the peer actually said.

## Where your data lives

For a network module, ZNC's per-module storage is:

```
~/.znc/users/<user>/networks/<network>/moddata/otr4/
    keys.json           long-term keys        (mode 0600)
    fingerprints.json   peers and their trust status
    config.json         policies
```

`keys.json` holds your Ed448 secret and forging key for that network. It is
written with mode 0600 through an atomic replace, so an interrupted write
cannot corrupt it. Everything in the other two files is public information.

Back `keys.json` up if you care about keeping your fingerprint stable — losing
it means everyone who verified you has to do it again. Deleting it, or running
`keygen`, is the correct response to believing the server was compromised.

## Layout, and why it is flat

```
otr4/
  __init__.py     the ZNC module: hooks, commands, presentation
  session.py      the OTRv4 state machine        \
  ratchet.py      double ratchet + brace key      |
  proto.py        wire format and fragmentation   |  shared verbatim with
  profile.py      client profiles                 |  hexchat-otr4, where they
  ringsig.py      ring signatures (RSig)          |  live in an otr4lib/
  smp.py          socialist millionaires          |  package
  crypto.py       SHAKE-256 KDF, ChaCha20, DH     |
  ed448.py        Ed448-Goldilocks arithmetic    /
```

The protocol modules sit flat next to `__init__.py` rather than in a nested
`otr4lib/` package, and that is not cosmetic.

ZNC's modpython does not put a module's directory on `sys.path`. It imports
modules as `znc_modules.<name>` through its own meta path finder, so a plain
`import otr4lib` cannot work. And that finder resolves a package's submodules
against the **top-level** module's directory — it indexes `parts[1]`, never the
immediate parent — so `znc_modules.otr4.otr4lib.crypto` ends up looking for
`otr4/crypto.py`, does not find it, and raises `ImportError`. A ZNC module may
be a package with submodules directly inside it; **a package nested one level
deeper cannot be imported at all.**

Because the shared files already use relative imports (`from . import crypto`),
copying them flat needs no edits at all. `sync-lib.sh` refreshes them from
`hexchat-otr4` byte for byte, and `tests/test_loader.py` runs ZNC's own finder —
the real code, lifted out of the installed `znc.py` — so this cannot regress
unnoticed.

## Development

```sh
python3 -m unittest discover -s tests -t .
```

**`tests/test_module.py`** runs two copies of the module against each other
through a fake ZNC that models the parts with real semantics — `String` is
mutable through `.s` because ZNC passes message text by reference, hooks return
the same `CONTINUE`/`HALT` constants, and clients have a `self-message`
capability. The oracle throughout is the wire: every test that claims a message
was encrypted asserts that the plaintext does not appear in what was handed to
`PutIRC`. It covers the handshake, ratcheting across many messages,
fragmentation and reassembly, actions, SMP success and failure, policy
handling, renames, quits, persistence across a reload, and that encryption
failure never falls back to plaintext.

**`tests/test_interop.py`** runs this module against the actual HexChat
plugin, both loaded into one process with their own fake hosts. The two share
the protocol implementation but not the glue, and the glue is where the
participant identifiers come from — so a divergence there is invisible to
either side's own tests and shows up only as a handshake that will not
authenticate. It skips unless `hexchat-otr4` is checked out beside this
project, or `HEXCHAT_OTR4` points at it.

**`tests/test_loader.py`** guards the import layout described above by
executing ZNC's real `ZNCModuleFinder` with a stubbed module-directory
registry. It needs `znc-modpython` installed, or `ZNC_MODPYTHON_PY` pointing at
its `znc.py`, and skips otherwise.

To work on the protocol itself, do it in `hexchat-otr4/otr4lib` — that is
upstream for these files — and run `./sync-lib.sh` here afterwards.

## Interoperability

The OTRv4 draft leaves two points to the implementer. Both are fixed the same
way here as in `hexchat-otr4`, and documented at the top of `otr4/session.py`:

* **`phi`, the shared session state** bound into the DAKE transcript, is built
  from the two instance tags and the four "first" ratchet keys, ordered by
  instance tag so both sides compute identical bytes, followed by the two
  `network/nick` participant identifiers in lexicographic order. Binding the
  nicks means a handshake completed with one person cannot be relayed into a
  conversation with someone else.
* **Diffie-Hellman values inside hashed transcripts** carry their MPI length
  prefix, so a transcript cannot be made ambiguous by a value with leading zero
  bytes.

Two implementations that disagree on either point will complete a handshake and
then fail to exchange messages. If you are testing against another OTRv4
implementation and see exactly that, this is the first place to look.

### Agreeing on the participant identifiers

Because `phi` binds `network/nick` for both parties, the two ends must derive
**byte-identical** strings or the handshake fails to authenticate. The nicks
take care of themselves. The network name does not: IRC has no canonical name
for a network that every client agrees on, and ZNC's own label for one is
simply whatever you typed when you added it.

So the name used here is, in order of preference:

1. an explicit override — `/msg *otr4 network Libera.Chat`
2. the `NETWORK` token the server advertises in ISUPPORT, which is the same
   for everyone connected to it
3. ZNC's label for the network, as a last resort

This is deliberately kept separate from the name used for storage, which stays
tied to ZNC's label so that your keys and fingerprints do not move when a
server changes what it advertises.

`hexchat-otr4` derives it the same way, from the same ISUPPORT token, so the
two interoperate without either side configuring anything. If the other end
derives something different — a client that uses its own configured name for
the network, say — set the override on one side so they match. `status` and
`network` both print the identity in use.

## Troubleshooting

**`Unable to load module otr4`** — `modpython` is not loaded. Run
`/msg *status LoadMod modpython` first.

**`Python module doesn't have class named otr4`** — the directory was copied
without its `__init__.py`, or something else on the module path is called
`otr4`.

**Nothing is encrypted and `start` does nothing** — check `status`. If it says
`policy never`, that peer is excluded. If the handshake never completes, the
other end probably has no OTRv4 support; there is no OTRv3 fallback.

**Messages arrive very slowly** — ZNC's flood protection meeting OTRv4's
padding. `/msg *status SetFloodRate 0.3`.

**`OTR error: Auth-R authentication failed`** (or `Auth-I`) — the two ends
computed different handshake transcripts, so the signature could not verify.
It means one of three things:

1. **Your nick changed** between starting the handshake and completing it.
   Both nicks are bound into the transcript. The module notices this and tells
   you; just run `start` again.
2. **You disagree about the network's name.** The transcript includes it, and
   your client and theirs may not call this network the same thing. Compare
   `/msg *otr4 network` on both ends and set them to match:
   `/msg *otr4 network Libera.Chat`. See
   [Interoperability](#interoperability).
3. **Someone really is interfering.** If neither of the above explains it, do
   not brush past it.

`status` prints the exact identity strings being used, which is the fastest
way to tell case 2 from case 3.

**`Unreadable encrypted message`** — usually one side restarted and lost its
session keys while the other kept sending. Run `finish` on both ends and
`start` again.

**`The message above arrived UNENCRYPTED`** — exactly what it says: your peer
sent plaintext into what you believed was an encrypted conversation. Their
session may have ended without yours noticing. Set `policy always` for that
peer if you never want the reverse to happen to you.

## See also

* `hexchat-otr4` — the same protocol implementation as a client-side HexChat
  plugin, where the keys stay on your own machine instead of the bouncer.
* [OTRv4 specification](https://github.com/otrv4/otrv4) — the draft this
  implements.

## Licence and credits

Released into the public domain under [CC0 1.0](LICENSE), the same terms as
`hexchat-otr4`, whose protocol implementation this vendors.

The OTRv4 specification is developed by the OTRv4 team at
<https://github.com/otrv4/otrv4>. This is an independent implementation and is
not affiliated with or endorsed by them.

Standards used: [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032) (Ed448),
[RFC 7748](https://www.rfc-editor.org/rfc/rfc7748) (Curve448),
[RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) (ChaCha20),
[RFC 3526](https://www.rfc-editor.org/rfc/rfc3526) (3072-bit MODP group),
[FIPS 202](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf)
(SHAKE-256).
