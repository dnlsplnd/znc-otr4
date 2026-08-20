"""OTRv4 encryption for ZNC.

This module holds the OTR conversation on the *bouncer* side: ciphertext
travels between ZNC and the remote peer, while the traffic between your IRC
client and ZNC carries plaintext.  That is the only arrangement possible for a
bouncer, and it has consequences worth understanding before you rely on it:

  * ZNC sees every message in the clear, so the machine running ZNC is part of
    your trusted base.  Anyone with root there, or with your ZNC config and
    module data, can read your conversations.
  * The client-to-ZNC hop is protected only by ZNC's own TLS.  Run ZNC with
    SSL enabled, or the "encrypted" conversation is readable on that hop.
  * In exchange you get OTR from every client you attach, including mobile
    ones that have no OTR support, plus working playback buffers and logs.

If you need the endpoint itself to hold the keys, use an OTR plugin in your
client instead; `hexchat-otr4` is the sibling of this module and shares its
protocol implementation.

The protocol lives in the modules vendored alongside this one and is entirely
transport agnostic: `Session.send()` and `Session.receive()` consume and
produce the strings that belong in a PRIVMSG, and everything here is the glue
that moves them through ZNC.
"""

import traceback

import znc

from . import profile as profile_mod
from . import proto
from . import session as session_mod
from . import smp as smp_mod
from .store import (POLICIES, POLICY_ALWAYS, POLICY_NEVER, Store, policy_flags)

VERSION = "1.0"

# How often idle sessions are checked for expiry.
TIMER_INTERVAL = 60


class Peer:
    """Identifies one correspondent on the network this module is loaded on.

    Two different names for the network are in play here, deliberately.
    `network` is ZNC's own label for it, which is whatever the user typed when
    adding it, and it keys the stored keys and fingerprints -- so it has to
    stay stable no matter what the server says.  `realm` is the name that goes
    into the handshake transcript, which both ends must derive *identically*
    or the handshake cannot authenticate; it defaults to the network name the
    server advertises in ISUPPORT, which is the only value the two of you can
    independently agree on.
    """

    __slots__ = ("network", "realm", "nick", "our_nick")

    def __init__(self, network, nick, our_nick, realm=None):
        self.network = network
        self.realm = realm or network
        self.nick = nick
        self.our_nick = our_nick

    @property
    def key(self):
        return self.nick.lower()

    @property
    def account_id(self):
        return self.network.lower()

    @property
    def peer_id(self):
        return self.nick.lower()

    @property
    def our_id(self):
        return "%s/%s" % (self.realm.lower(), self.our_nick.lower())

    @property
    def their_id(self):
        return "%s/%s" % (self.realm.lower(), self.nick.lower())


class ExpiryTimer(znc.Timer):
    """Drives session expiry; ZNC has no equivalent of a plugin main loop."""

    module = None

    def RunJob(self):
        # The module reference is set by whoever created the timer; relying on
        # GetModule() would work too, but this keeps the link explicit.
        if self.module is not None:
            self.module.expire_sessions()


class otr4(znc.Module):
    description = "OTRv4 end-to-end encryption for private messages"
    module_types = [znc.CModInfo.NetworkModule]
    wiki_page = "otr4"

    # -- lifecycle ----------------------------------------------------------

    def OnLoad(self, args, message):
        try:
            self.store = Store(self.GetSavePath())
        except Exception as exc:
            message.s = "Could not open OTR storage: %s" % exc
            return False

        self.sessions = {}
        self.last_peer = None
        self._flood_warned = False
        timer = self.CreateTimer(ExpiryTimer, interval=TIMER_INTERVAL,
                                 cycles=0, label="otr4-expiry",
                                 description="Expires idle OTRv4 sessions")
        timer.module = self
        message.s = ("OTRv4 %s loaded. Say 'help' to this module for "
                     "commands." % VERSION)
        return True

    def OnShutdown(self):
        # End cleanly so peers are not left talking into a dead session.
        for key, session in list(getattr(self, "sessions", {}).items()):
            try:
                if session.is_encrypted():
                    peer = Peer(self.network_name(), key, self.our_nick())
                    self.send_wire(peer, session.end().to_send)
            except Exception:
                pass
        self.sessions = {}

    # -- context helpers ----------------------------------------------------

    def network_name(self):
        network = self.GetNetwork()
        return network.GetName() if network else ""

    def our_nick(self):
        network = self.GetNetwork()
        return network.GetCurNick() if network else ""

    def peer_for(self, nick):
        return Peer(self.network_name(), nick, self.our_nick(),
                    realm=self.identity_realm())

    def identity_realm(self):
        """The network name that goes into the handshake transcript.

        Both ends have to derive the same string. ZNC's own label for a
        network is whatever the user typed when adding it, so it is no use
        here; the name the server advertises in ISUPPORT is the same for
        everyone connected to it. An explicit override wins over both, because
        no amount of guessing can guarantee agreement with an arbitrary
        client on the other end.
        """
        override = self.store.get_option("identity_realm")
        if override:
            return override
        network = self.GetNetwork()
        if network is not None:
            try:
                sock = network.GetIRCSock()
                if sock is not None:
                    advertised = sock.GetISupport("NETWORK", "")
                    if advertised:
                        return advertised
            except Exception:
                pass
        return self.network_name()

    def get_session(self, peer, create=True):
        existing = self.sessions.get(peer.key)
        if existing is not None:
            # Both nicks go into the DAKE transcript, so a session created
            # before a nick change would compute a different transcript than
            # the peer does and fail to authenticate.  Refresh whenever no
            # handshake is currently relying on the value.
            if existing.state == session_mod.STATE_START:
                existing.our_id = peer.our_id
                existing.their_id = peer.their_id
            return existing
        if not create:
            return None

        account = self.store.account(peer.account_id)
        policy = self.store.policy(peer.account_id, peer.peer_id)
        session = session_mod.Session(
            account,
            our_id=peer.our_id,
            their_id=peer.their_id,
            max_size=self.max_message_size(peer),
            policy=policy_flags(policy),
        )
        self.sessions[peer.key] = session
        return session

    def max_message_size(self, peer):
        """Room for an encoded message after the PRIVMSG envelope.

        A 512-byte IRC line has to hold ":nick!user@host PRIVMSG target :",
        the payload and CRLF.  ZNC knows the real hostmask, so use it rather
        than guessing at a worst case.
        """
        network = self.GetNetwork()
        overhead = 0
        if network is not None:
            try:
                overhead = len(network.GetIRCNick().GetNickMask())
            except Exception:
                overhead = 0
        overhead = overhead or 60
        return max(200, 500 - overhead - len(peer.nick) - len(" PRIVMSG  :\r\n"))

    # -- transmitting -------------------------------------------------------

    def send_wire(self, peer, messages):
        """Put OTR wire messages on the network, one PRIVMSG each."""
        if not messages:
            return
        self.warn_about_flood(len(messages))
        for message in messages:
            self.PutIRC("PRIVMSG %s :%s" % (peer.nick, message))

    def warn_about_flood(self, count):
        """ZNC paces its own output, which delays fragmented messages.

        CIRCSock allows a burst of lines and then throttles to one line per
        second by default.  OTRv4 pads every message to a uniform size, so
        even a short one takes a few fragments and sustained conversation runs
        into that limit.  Say so once rather than leaving the user to wonder
        why their messages are arriving slowly.
        """
        if count < 3 or self._flood_warned:
            return
        self._flood_warned = True
        self.PutModule(
            "Note: OTRv4 pads messages, so that one took %d IRC lines. ZNC "
            "sends a short burst and then throttles to about one line per "
            "second, which will lag a busy conversation; "
            "'/msg *status SetFloodRate 0.3' on this network makes it "
            "snappier." % count)

    def echo_to_clients(self, peer, text):
        """Show the user their own message on their *other* clients.

        ZNC normally relays a query message you send to the rest of your
        attached clients that asked for self-messages.  We suppressed the
        original line to send ciphertext instead, so that relay is ours to do,
        and it has to carry the plaintext.
        """
        network = self.GetNetwork()
        if network is None:
            return
        try:
            mask = network.GetIRCNick().GetNickMask()
        except Exception:
            return
        line = ":%s PRIVMSG %s :%s" % (mask, peer.nick, text)
        sender = self.GetClient()
        for client in network.GetClients():
            if client == sender:
                continue
            try:
                if client.HasSelfMessage():
                    client.PutClient(line)
            except Exception:
                pass

    def drive(self, peer, result):
        """Send whatever a Result produced and report its events."""
        if result.to_send:
            self.send_wire(peer, result.to_send)
        self.handle_events(peer, result)
        return result

    # -- reporting ----------------------------------------------------------

    def notify(self, peer, text):
        """Status output.

        A bouncer has no per-query window it can safely write to: a notice
        that appeared to come from the peer would be indistinguishable from
        one they sent, so everything goes to the module's own window.
        """
        if peer is None:
            self.PutModule(text)
        else:
            self.PutModule("[%s] %s" % (peer.nick, text))

    def handle_events(self, peer, result):
        """Turn protocol events into user-visible notices."""
        session = self.sessions.get(peer.key)

        for kind, detail in result.events:
            if kind == "established":
                self.report_established(peer, detail)
            elif kind == "starting":
                self.notify(peer, "Starting OTRv4 conversation...")
            elif kind == "ended":
                self.notify(peer, "OTRv4 conversation ended.")
            elif kind == "remote_ended":
                self.notify(peer, "%s ended the OTRv4 conversation. Messages "
                                  "you send now will NOT be delivered - use "
                                  "'finish %s' or 'start %s'."
                            % (peer.nick, peer.nick, peer.nick))
            elif kind == "expired":
                self.notify(peer, "Session expired; keys discarded.")
            elif kind == "not_delivered":
                self.notify(peer, "Message NOT sent: the OTRv4 session is "
                                  "finished.")
            elif kind == "queued":
                self.notify(peer, "Message queued until encryption is "
                                  "established.")
            elif kind == "dake_failed":
                self.notify(peer, "%d message(s) typed during the handshake "
                                  "were NOT sent:" % len(detail))
                for text in detail:
                    self.notify(peer, "  %s" % text)
            elif kind == "flushed":
                for text in detail:
                    self.echo_to_clients(peer, text)
            elif kind == "sent_plaintext":
                pass
            elif kind == "received_plaintext":
                self.notify(peer, "The last message from %s arrived "
                                  "UNENCRYPTED." % peer.nick)
            elif kind == "unreadable":
                self.notify(peer, "Unreadable encrypted message (%s)." % detail)
            elif kind == "remote_error":
                self.notify(peer, "%s reported an OTR error: %s"
                            % (peer.nick, detail))
            elif kind == "error":
                self.notify(peer, "OTR error: %s" % detail)
            elif kind == "unsupported_version":
                self.notify(peer, "%s offered unsupported OTR version(s): %s"
                            % (peer.nick, detail))
            elif kind == "smp_started":
                self.notify(peer, "Authenticating %s..." % peer.nick)
            elif kind == "smp_question":
                self.report_smp_question(peer, detail)
            elif kind == "smp_responded":
                self.notify(peer, "Answer sent; waiting for %s..." % peer.nick)
            elif kind == "smp_result":
                self.report_smp_result(peer, detail)
            elif kind == "smp_aborted":
                self.notify(peer, "Authentication aborted.")
            elif kind == "smp_failed":
                self.notify(peer, "Authentication failed: %s" % detail)

        if session is not None and session.is_encrypted():
            self.last_peer = peer.nick

    def report_established(self, peer, fingerprint):
        is_new, trusted = self.store.record_fingerprint(
            peer.account_id, peer.peer_id, fingerprint)
        state = "trusted" if trusted else "UNVERIFIED"
        self.notify(peer, "OTRv4 conversation established (%s)." % state)
        if not trusted:
            if is_new:
                self.notify(peer, "New fingerprint:")
            self.notify(peer, "  %s"
                        % profile_mod.format_fingerprint(fingerprint))
            self.notify(peer, "  Verify with 'auth %s <shared secret>', or "
                              "compare the fingerprint and run 'trust %s'."
                        % (peer.nick, peer.nick))

    def report_smp_question(self, peer, question):
        if question:
            self.notify(peer, "%s asks: %s" % (peer.nick, question))
        else:
            self.notify(peer, "%s wants to authenticate you." % peer.nick)
        self.notify(peer, "Reply with: respond %s <secret>" % peer.nick)

    def report_smp_result(self, peer, outcome):
        if outcome == smp_mod.SUCCEEDED:
            self.store.set_trust(peer.account_id, peer.peer_id, True)
            self.notify(peer, "Authentication SUCCEEDED. This conversation is "
                              "verified.")
        else:
            self.notify(peer, "Authentication FAILED. The secrets did not "
                              "match, or someone is intercepting your "
                              "messages.")

    # -- failure handling ---------------------------------------------------

    def report_crash(self, where, exc_info=""):
        self.PutModule("Internal error in %s; please report this:" % where)
        for line in (exc_info or traceback.format_exc()).rstrip().split("\n"):
            self.PutModule("  " + line)

    # -- incoming -----------------------------------------------------------

    def OnPrivMsg(self, nick, message):
        # Failing open here only means the user sees an unreadable blob, so a
        # bug must never cost them the message itself.
        try:
            return self._on_priv_msg(nick, message)
        except Exception:
            self.report_crash("incoming message handling")
            return znc.CONTINUE

    def _on_priv_msg(self, nick, message):
        sender = nick.GetNick()
        our = self.our_nick()
        if not sender or sender.lower() == our.lower():
            return znc.CONTINUE

        text = message.s
        peer = self.peer_for(sender)
        policy = self.store.policy(peer.account_id, peer.peer_id)
        wire = is_otr_wire(text)

        if policy == POLICY_NEVER and not wire:
            return znc.CONTINUE

        session = self.get_session(
            peer, create=wire or policy != POLICY_NEVER)
        if session is None:
            return znc.CONTINUE

        # An ordinary plaintext message with no OTR involvement at all: leave
        # it completely alone, including its message tags.
        if (not wire and session.state == session_mod.STATE_START
                and policy != POLICY_ALWAYS):
            versions, _cleaned = proto.find_whitespace_tag(text)
            if not versions:
                return znc.CONTINUE

        result = session.receive(text)
        self.drive(peer, result)

        if result.display:
            # Handing the plaintext back to ZNC rather than writing to the
            # clients ourselves is what keeps playback buffers, logging and
            # every other module working normally.
            message.s = result.display
            self.last_peer = peer.nick
            return znc.CONTINUE

        # Protocol traffic, an incomplete fragment or an empty payload: none
        # of it belongs in the user's window.
        if wire or result.display == "":
            return znc.HALT
        return znc.CONTINUE

    def OnPrivAction(self, nick, message):
        try:
            sender = nick.GetNick()
            session = self.sessions.get(sender.lower()) if sender else None
            if session is not None and session.is_encrypted():
                self.notify(self.peer_for(sender),
                            "The last action from %s arrived UNENCRYPTED."
                            % sender)
        except Exception:
            self.report_crash("incoming action handling")
        return znc.CONTINUE

    # -- outgoing -----------------------------------------------------------

    def OnUserMsg(self, target, message):
        # Failing closed: if anything goes wrong on the way to the wire we
        # drop the message rather than risk sending it in the clear.
        try:
            return self._on_user_msg(target, message)
        except Exception:
            self.report_crash("outgoing message handling")
            self.PutModule("The message was NOT sent, to avoid transmitting "
                           "it unencrypted.")
            return znc.HALT

    def _on_user_msg(self, target, message):
        name = target.s
        text = message.s
        if not name or not text or self.is_channel(name):
            return znc.CONTINUE

        peer = self.peer_for(name)
        policy = self.store.policy(peer.account_id, peer.peer_id)
        if policy == POLICY_NEVER:
            return znc.CONTINUE

        session = self.get_session(peer, create=(policy == POLICY_ALWAYS))
        if session is None:
            return znc.CONTINUE
        if (session.state == session_mod.STATE_START
                and policy != POLICY_ALWAYS
                and not session.policy.get("send_whitespace_tag")):
            return znc.CONTINUE

        result = session.send(text)

        if len(result.to_send) == 1 and not is_otr_wire(result.to_send[0]):
            # Still plaintext, possibly with a whitespace tag appended.  Let
            # ZNC send it so its own relay and buffering apply unchanged.
            self.handle_events(peer, result)
            message.s = result.to_send[0]
            return znc.CONTINUE

        self.drive(peer, result)
        if result.to_send:
            self.echo_to_clients(peer, text)
        return znc.HALT

    def OnUserAction(self, target, message):
        try:
            return self._on_user_action(target, message)
        except Exception:
            self.report_crash("outgoing action handling")
            self.PutModule("The action was NOT sent, to avoid transmitting "
                           "it unencrypted.")
            return znc.HALT

    def _on_user_action(self, target, message):
        name = target.s
        if not name or self.is_channel(name):
            return znc.CONTINUE

        # Actions are only intercepted once a conversation is actually
        # encrypted; there is nothing useful to advertise on one otherwise.
        session = self.sessions.get(name.lower())
        if session is None or not session.is_encrypted():
            return znc.CONTINUE

        peer = self.peer_for(name)
        wrapped = "\001ACTION %s\001" % message.s
        result = session.send(wrapped)
        self.drive(peer, result)
        if result.to_send:
            self.echo_to_clients(peer, wrapped)
        return znc.HALT

    # -- peer lifecycle -----------------------------------------------------

    def OnQuit(self, nick, message, chans):
        try:
            name = nick.GetNick()
            session = self.sessions.pop(name.lower(), None) if name else None
            if session is not None and session.is_encrypted():
                self.notify(self.peer_for(name),
                            "%s disconnected; the OTRv4 session was closed."
                            % name)
        except Exception:
            pass
        return znc.CONTINUE

    def OnNick(self, nick, new_nick, chans):
        """Follow a renamed peer, or notice that we renamed ourselves.

        The conversation is authenticated by the peer's long-term key, not by
        the nick they happen to be using, so a session survives the rename.
        The handshake is a different matter: both nicks are bound into its
        transcript, so a rename while one is in flight dooms it.
        """
        try:
            old = nick.GetNick()
            if old and new_nick and new_nick.lower() == self.our_nick().lower():
                return self._on_our_own_nick_change(old, new_nick)
            session = self.sessions.pop(old.lower(), None) if old else None
            if session is None:
                return znc.CONTINUE
            self.sessions[new_nick.lower()] = session
            if session.is_encrypted():
                if self.last_peer and self.last_peer.lower() == old.lower():
                    self.last_peer = new_nick
                self.notify(self.peer_for(new_nick),
                            "%s is now known as %s; the OTRv4 session "
                            "follows them." % (old, new_nick))
        except Exception:
            pass
        return znc.CONTINUE

    def _on_our_own_nick_change(self, old, new_nick):
        """Re-derive our side of every handshake identity."""
        for name, session in list(self.sessions.items()):
            peer = self.peer_for(name)
            if session.state in (session_mod.STATE_WAITING_AUTH_R,
                                 session_mod.STATE_WAITING_AUTH_I):
                # The peer computes the transcript from the nick they can see,
                # which just changed underneath them.  This handshake can no
                # longer authenticate, so say so rather than let it time out
                # into a confusing failure minutes later.
                self.drive(peer, session.reset())
                self.notify(peer, "You changed nick from %s to %s during the "
                                  "OTRv4 handshake, which cannot complete "
                                  "across a rename. Run 'start %s' again."
                            % (old, new_nick, name))
            if not session.is_encrypted():
                session.our_id = peer.our_id
        return znc.CONTINUE

    def is_channel(self, name):
        network = self.GetNetwork()
        if network is not None:
            try:
                return network.IsChan(name)
            except Exception:
                pass
        return name[:1] in "#&!+"

    def expire_sessions(self):
        """Discard the keys of conversations that have gone quiet."""
        try:
            for name, session in list(self.sessions.items()):
                result = session.expire_if_idle()
                if result is not None:
                    self.drive(self.peer_for(name), result)
        except Exception:
            self.report_crash("session expiry")

    # -- commands -----------------------------------------------------------

    HELP = [
        "OTRv4 commands. [nick] defaults to the peer you last had an",
        "encrypted conversation with on this network.",
        "  start [nick]              request an encrypted conversation",
        "  finish [nick]             end the encrypted conversation",
        "  status [nick]             show the state of a conversation",
        "  auth [nick] <secret>      verify a peer with a shared secret (SMP)",
        "  ask [nick] <question>|<secret>   same, but send a question first",
        "  respond [nick] <secret>   answer a peer's authentication request",
        "  authabort [nick]          abort authentication",
        "  trust [nick]              mark the current fingerprint as verified",
        "  distrust [nick]           revoke that verification",
        "  forget [nick]             forget a stored fingerprint",
        "  fingerprint [nick]        show your fingerprint, or a peer's",
        "  fingerprints              list all stored fingerprints",
        "  policy <%s> [nick]" % "|".join(POLICIES),
        "  network [name|auto]       the network name used in handshakes;",
        "                            both ends must agree on it",
        "  keygen                    generate a new long-term key",
        "  version                   show the module version",
    ]

    def OnModCommand(self, line):
        try:
            return self._on_mod_command(line)
        except Exception:
            self.report_crash("command handling")
            return znc.CONTINUE

    def _on_mod_command(self, line):
        parts = line.split()
        if not parts:
            return self.command_help()
        name = parts[0].lower()
        args = parts[1:]
        # Everything after the subcommand, unsplit, for secrets and questions.
        rest = line.split(None, 1)[1] if len(parts) > 1 else ""

        if name in ("help", "?"):
            return self.command_help()
        if name == "version":
            self.PutModule("OTRv4 module version %s" % VERSION)
            return znc.CONTINUE
        if name == "fingerprints":
            return self.command_fingerprints()
        if name == "policy":
            return self.command_policy(args)
        if name == "keygen":
            return self.command_keygen()
        if name in ("network", "realm"):
            return self.command_realm(args)

        # The remaining commands act on one peer.  A leading argument is that
        # peer only when it is not itself the payload of the command.
        takes_text = name in ("auth", "ask", "respond")
        nick, text = self.split_peer(name, args, rest, takes_text)
        if nick is None:
            self.PutModule("No peer given, and no recent conversation to "
                           "assume. Try '%s <nick>'." % name)
            return znc.CONTINUE
        peer = self.peer_for(nick)

        if name == "start":
            return self.command_start(peer)
        if name == "finish":
            return self.command_finish(peer)
        if name == "status":
            return self.command_status(peer)
        if name == "auth":
            return self.command_auth(peer, text)
        if name == "ask":
            return self.command_ask(peer, text)
        if name == "respond":
            return self.command_respond(peer, text)
        if name == "authabort":
            return self.command_authabort(peer)
        if name == "trust":
            return self.command_trust(peer, True)
        if name == "distrust":
            return self.command_trust(peer, False)
        if name == "forget":
            return self.command_forget(peer)
        if name == "fingerprint":
            return self.command_fingerprint(peer)

        self.PutModule("Unknown command %r. Say 'help' for the list." % name)
        return znc.CONTINUE

    def split_peer(self, name, args, rest, takes_text):
        """Work out which argument is the nick and which is the payload.

        `auth`, `ask` and `respond` carry free text, so their first word is
        only a nick if we have some reason to believe it is one: an existing
        session, or a stored fingerprint.  Otherwise the whole argument is
        treated as the secret and the peer is the one last spoken to.
        """
        if not args:
            return (self.last_peer, "")
        if not takes_text:
            return (args[0], "")

        candidate = args[0].lower()
        known = (candidate in self.sessions
                 or self.store.get_fingerprint(
                     self.network_name().lower(), candidate) is not None)
        if known and len(args) > 1:
            return (args[0], rest.split(None, 1)[1])
        return (self.last_peer, rest)

    def command_help(self):
        for line in self.HELP:
            self.PutModule(line)
        return znc.CONTINUE

    def command_start(self, peer):
        session = self.get_session(peer)
        if not session.is_encrypted():
            # Drop any half-finished handshake first: it may have been built
            # under a nick we no longer have, and it would go on queueing
            # messages instead of sending them.
            self.drive(peer, session.reset())
            session.our_id = peer.our_id
            session.their_id = peer.their_id
        self.drive(peer, session.start())
        return znc.CONTINUE

    def command_finish(self, peer):
        session = self.sessions.get(peer.key)
        if session is None or session.state == session_mod.STATE_START:
            self.notify(peer, "No OTRv4 conversation to end.")
            return znc.CONTINUE
        if session.is_encrypted():
            self.drive(peer, session.end())
        else:
            # Mid-handshake or finished: there is nothing to tell the peer,
            # but the session still has to be cleared or it keeps queueing.
            self.drive(peer, session.reset())
            self.notify(peer, "Abandoned the unfinished OTRv4 handshake; "
                              "messages are going out in the clear again.")
        return znc.CONTINUE

    def command_status(self, peer):
        session = self.sessions.get(peer.key)
        policy = self.store.policy(peer.account_id, peer.peer_id)
        if session is None:
            self.PutModule("%s: no OTR session (policy: %s)."
                           % (peer.nick, policy))
            return znc.CONTINUE
        self.PutModule("%s: state %s, policy %s."
                       % (peer.nick, session.state, policy))
        if session.is_encrypted():
            entry = self.store.get_fingerprint(peer.account_id, peer.peer_id)
            verified = entry.get("trusted") if entry else False
            self.PutModule("  peer fingerprint (%s):"
                           % ("verified" if verified else "UNVERIFIED"))
            self.PutModule("    %s" % profile_mod.format_fingerprint(
                session.their_fingerprint()))
            if session.ssid:
                self.PutModule("  secure session id: %s %s"
                               % (session.ssid[:4].hex(),
                                  session.ssid[4:].hex()))
        self.PutModule("  handshake identities: %s <-> %s"
                       % (session.our_id, session.their_id))
        self.PutModule("  (both ends must derive these identically, or the "
                       "handshake fails to authenticate)")
        return znc.CONTINUE

    def require_encrypted(self, peer):
        session = self.sessions.get(peer.key)
        if session is None or not session.is_encrypted():
            self.notify(peer, "Start an encrypted conversation first: "
                              "'start %s'." % peer.nick)
            return None
        return session

    def command_auth(self, peer, secret):
        session = self.require_encrypted(peer)
        if session is None:
            return znc.CONTINUE
        if not secret:
            self.PutModule("Usage: auth [nick] <shared secret>")
            return znc.CONTINUE
        self.drive(peer, session.start_smp(secret.encode("utf-8")))
        return znc.CONTINUE

    def command_ask(self, peer, rest):
        session = self.require_encrypted(peer)
        if session is None:
            return znc.CONTINUE
        if "|" not in rest:
            self.PutModule("Usage: ask [nick] <question>|<secret>")
            return znc.CONTINUE
        question, _, secret = rest.partition("|")
        self.drive(peer, session.start_smp(secret.strip().encode("utf-8"),
                                           question.strip().encode("utf-8")))
        return znc.CONTINUE

    def command_respond(self, peer, secret):
        session = self.require_encrypted(peer)
        if session is None:
            return znc.CONTINUE
        if not secret:
            self.PutModule("Usage: respond [nick] <secret>")
            return znc.CONTINUE
        self.drive(peer, session.respond_smp(secret.encode("utf-8")))
        return znc.CONTINUE

    def command_authabort(self, peer):
        session = self.require_encrypted(peer)
        if session is None:
            return znc.CONTINUE
        self.drive(peer, session.abort_smp())
        return znc.CONTINUE

    def command_trust(self, peer, trusted):
        entry = self.store.get_fingerprint(peer.account_id, peer.peer_id)
        if entry is None:
            self.PutModule("No fingerprint stored for %s yet." % peer.nick)
            return znc.CONTINUE
        self.store.set_trust(peer.account_id, peer.peer_id, trusted)
        self.PutModule("%s is now %s." % (
            peer.nick, "verified" if trusted else "unverified"))
        return znc.CONTINUE

    def command_forget(self, peer):
        session = self.sessions.pop(peer.key, None)
        if session is not None and session.is_encrypted():
            self.drive(peer, session.end())
        if self.store.forget_fingerprint(peer.account_id, peer.peer_id):
            self.PutModule("Forgot the stored fingerprint for %s." % peer.nick)
        else:
            self.PutModule("No fingerprint stored for %s." % peer.nick)
        return znc.CONTINUE

    def command_fingerprint(self, peer):
        account = self.store.account(peer.account_id)
        self.PutModule("Your fingerprint on %s:" % peer.account_id)
        self.PutModule("  %s"
                       % profile_mod.format_fingerprint(account.fingerprint()))
        entry = self.store.get_fingerprint(peer.account_id, peer.peer_id)
        if entry:
            self.PutModule("%s's fingerprint (%s):" % (
                peer.nick,
                "verified" if entry.get("trusted") else "unverified"))
            self.PutModule("  %s" % profile_mod.format_fingerprint(
                bytes.fromhex(entry["fingerprint"])))
        return znc.CONTINUE

    def command_fingerprints(self):
        known = self.store.known_fingerprints(self.network_name().lower())
        if not known:
            self.PutModule("No fingerprints stored for this network yet.")
            return znc.CONTINUE
        for _account, peer_id, entry in known:
            self.PutModule("%s  %s  %s" % (
                "verified  " if entry.get("trusted") else "unverified",
                profile_mod.format_fingerprint(
                    bytes.fromhex(entry["fingerprint"])),
                peer_id))
        return znc.CONTINUE

    def command_policy(self, args):
        if not args:
            current = self.store.policy(self.network_name().lower(), None)
            self.PutModule("Policy for this network: %s" % current)
            self.PutModule("Usage: policy <%s> [nick]" % "|".join(POLICIES))
            return znc.CONTINUE

        name = args[0].lower()
        if name not in POLICIES:
            self.PutModule("Unknown policy %r. Choose one of: %s"
                           % (name, ", ".join(POLICIES)))
            return znc.CONTINUE

        network = self.network_name().lower()
        if len(args) > 1:
            self.store.set_policy(name, network, args[1].lower())
            self.PutModule("OTR policy for %s is now %s." % (args[1], name))
        else:
            self.store.set_policy(name, network)
            self.PutModule("OTR policy for this network is now %s." % name)

        for nick, session in self.sessions.items():
            session.policy = policy_flags(self.store.policy(network, nick))
        return znc.CONTINUE

    def command_realm(self, args):
        """Show or override the network name used in handshake transcripts."""
        if not args:
            override = self.store.get_option("identity_realm")
            self.PutModule("Handshake network name: %s (%s)"
                           % (self.identity_realm(),
                              "set here" if override
                              else "from the server, or ZNC's network name"))
            self.PutModule("Your handshake identity: %s"
                           % self.peer_for("someone").our_id)
            self.PutModule("If a handshake fails with 'authentication "
                           "failed', check this matches what the other end "
                           "calls this network, and set it with "
                           "'network <name>' if it does not.")
            return znc.CONTINUE

        value = args[0]
        if value.lower() in ("auto", "-", "default"):
            self.store.set_option("identity_realm", None)
            self.PutModule("Handshake network name back to automatic: %s"
                           % self.identity_realm())
        else:
            self.store.set_option("identity_realm", value)
            self.PutModule("Handshake network name is now %r." % value)

        # Anything already negotiated used the old value; anything not yet
        # started will pick the new one up on its own.
        for nick, session in list(self.sessions.items()):
            if not session.is_encrypted():
                self.drive(self.peer_for(nick), session.reset())
        self.PutModule("Run 'start <nick>' again for any conversation that "
                       "was mid-handshake.")
        return znc.CONTINUE

    def command_keygen(self):
        account_id = self.network_name().lower()
        for nick in list(self.sessions):
            session = self.sessions.pop(nick)
            if session.is_encrypted():
                self.send_wire(self.peer_for(nick), session.end().to_send)
        self.store.forget_account(account_id)
        account = self.store.account(account_id)
        self.PutModule("Generated a new OTRv4 key for %s." % account_id)
        self.PutModule("  %s"
                       % profile_mod.format_fingerprint(account.fingerprint()))
        return znc.CONTINUE


def is_otr_wire(text):
    """True if the text is OTR protocol traffic rather than a real message."""
    stripped = text.lstrip()
    return (stripped.startswith(proto.ENCODED_PREFIX)
            or stripped.startswith(proto.FRAGMENT_PREFIX)
            or stripped.startswith(proto.ERROR_PREFIX)
            or bool(proto.parse_query(stripped)))
