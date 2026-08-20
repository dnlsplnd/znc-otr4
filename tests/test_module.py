"""Drive two copies of the module against each other through a fake network.

The oracle throughout is the wire: whatever the module hands to `PutIRC` is
what a network operator would see, so every test that claims a message was
encrypted checks that the plaintext does not appear there.
"""

import os
import re
import shutil
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import fake_znc

fake_znc.install()

import otr4 as otr4_pkg
from otr4 import otr4 as OTRModule

PRIVMSG = re.compile(r"^PRIVMSG (\S+) :(.*)$", re.S)


class Endpoint:
    """One ZNC user with the OTR module loaded."""

    def __init__(self, nick, network="testnet", clients=1, isupport=None):
        self.nick = nick
        self.clients = [fake_znc.Client("client%d" % i)
                        for i in range(clients)]
        self.network = fake_znc.Network(network, nick, self.clients,
                                        isupport=isupport)
        self.module = OTRModule()
        self.module._network = self.network
        self.module._client = self.clients[0] if self.clients else None
        message = fake_znc.String()
        assert self.module.OnLoad("", message), message.s

    def destroy(self):
        shutil.rmtree(self.module.GetSavePath(), ignore_errors=True)

    # -- driving ------------------------------------------------------------

    def send(self, target, text):
        """The user types a message at their client."""
        t, m = fake_znc.String(target), fake_znc.String(text)
        ret = self.module.OnUserMsg(t, m)
        if ret == fake_znc.CONTINUE:
            # ZNC would have put this on the wire itself.
            self.module.PutIRC("PRIVMSG %s :%s" % (t.s, m.s))
        return ret

    def action(self, target, text):
        t, m = fake_znc.String(target), fake_znc.String(text)
        ret = self.module.OnUserAction(t, m)
        if ret == fake_znc.CONTINUE:
            self.module.PutIRC("PRIVMSG %s :\001ACTION %s\001" % (t.s, m.s))
        return ret

    def command(self, line):
        self.module.OnModCommand(line)

    def deliver(self, sender, text):
        """A PRIVMSG arrives from the network. Returns what clients see."""
        message = fake_znc.String(text)
        ret = self.module.OnPrivMsg(fake_znc.Nick(sender), message)
        if ret == fake_znc.CONTINUE:
            return message.s
        return None

    # -- inspection ---------------------------------------------------------

    def peer_id_for(self, nick):
        return self.module.peer_for(nick).our_id

    def drain_wire(self):
        lines, self.module.irc_out = self.module.irc_out, []
        return lines

    def drain_module(self):
        lines, self.module.module_out = self.module.module_out, []
        return lines


class Wire:
    """Carries PRIVMSGs between two endpoints and remembers everything."""

    def __init__(self, left, right):
        self.ends = {left.nick.lower(): left, right.nick.lower(): right}
        self.log = []
        self.delivered = {left.nick.lower(): [], right.nick.lower(): []}

    def pump(self, rounds=12):
        """Move traffic until both sides go quiet."""
        for _ in range(rounds):
            moved = False
            for name, endpoint in list(self.ends.items()):
                for line in endpoint.drain_wire():
                    match = PRIVMSG.match(line)
                    if not match:
                        continue
                    target, payload = match.group(1), match.group(2)
                    self.log.append((name, target, payload))
                    peer = self.ends.get(target.lower())
                    if peer is None:
                        continue
                    shown = peer.deliver(endpoint.nick, payload)
                    if shown is not None:
                        self.delivered[target.lower()].append(shown)
                    moved = True
            if not moved:
                break
        return self

    def payloads(self):
        return [payload for _sender, _target, payload in self.log]

    def shown_to(self, endpoint):
        return self.delivered[endpoint.nick.lower()]


class OTRModuleTest(unittest.TestCase):

    def setUp(self):
        self.alice = Endpoint("alice")
        self.bob = Endpoint("bob")
        self.addCleanup(self.alice.destroy)
        self.addCleanup(self.bob.destroy)
        self.wire = Wire(self.alice, self.bob)

    def establish(self):
        self.alice.command("start bob")
        self.wire.pump()
        return self

    # -- the basics ---------------------------------------------------------

    def test_plaintext_passes_through_untouched(self):
        self.assertEqual(self.alice.send("bob", "hello"), fake_znc.CONTINUE)
        self.wire.pump()
        self.assertEqual(self.wire.shown_to(self.bob), ["hello"])
        self.assertIn("hello", self.wire.payloads())

    def test_handshake_establishes_encryption(self):
        self.establish()
        alice_session = self.alice.module.sessions["bob"]
        bob_session = self.bob.module.sessions["alice"]
        self.assertTrue(alice_session.is_encrypted())
        self.assertTrue(bob_session.is_encrypted())
        # Both sides derived the same secure session id.
        self.assertEqual(alice_session.ssid, bob_session.ssid)

    def test_handshake_never_reaches_the_user(self):
        self.establish()
        self.assertEqual(self.wire.shown_to(self.bob), [])
        self.assertEqual(self.wire.shown_to(self.alice), [])

    def test_message_is_encrypted_on_the_wire(self):
        self.establish()
        secret = "the eagle lands at midnight"
        self.assertEqual(self.alice.send("bob", secret), fake_znc.HALT)
        self.wire.pump()

        self.assertEqual(self.wire.shown_to(self.bob), [secret])
        for payload in self.wire.payloads():
            self.assertNotIn(secret, payload)
            self.assertNotIn("eagle", payload)

    def test_replies_flow_back(self):
        self.establish()
        self.alice.send("bob", "ping")
        self.wire.pump()
        self.bob.send("alice", "pong")
        self.wire.pump()
        self.assertEqual(self.wire.shown_to(self.alice), ["pong"])

    def test_many_messages_keep_ratcheting(self):
        self.establish()
        expected = []
        for index in range(8):
            text = "message number %d" % index
            expected.append(text)
            self.alice.send("bob", text)
            self.wire.pump()
            self.bob.send("alice", "ack %d" % index)
            self.wire.pump()
        self.assertEqual(self.wire.shown_to(self.bob), expected)

    def test_long_message_is_fragmented_and_reassembled(self):
        self.establish()
        long_text = "y" * 4000
        self.alice.send("bob", long_text)
        fragments = [line for line in self.alice.module.irc_out]
        self.wire.pump()

        self.assertGreater(len(fragments), 1, "should have been fragmented")
        for line in fragments:
            self.assertLessEqual(len(line), 512)
        self.assertEqual(self.wire.shown_to(self.bob), [long_text])

    def test_action_survives_the_round_trip(self):
        self.establish()
        self.assertEqual(self.alice.action("bob", "waves"), fake_znc.HALT)
        self.wire.pump()
        self.assertEqual(self.wire.shown_to(self.bob), ["\001ACTION waves\001"])
        for payload in self.wire.payloads():
            self.assertNotIn("waves", payload)

    # -- the bouncer's own responsibilities ---------------------------------

    def test_other_clients_see_what_you_sent(self):
        """The plaintext relay ZNC would have done is ours once we HALT."""
        alice = Endpoint("alice", clients=2)
        self.addCleanup(alice.destroy)
        wire = Wire(alice, self.bob)
        alice.command("start bob")
        wire.pump()

        alice.send("bob", "for my other client")
        wire.pump()
        other = alice.clients[1].lines
        self.assertTrue(any("for my other client" in line for line in other),
                        "second client saw nothing: %r" % other)
        # ...but not the client that sent it, which already displayed it.
        self.assertEqual(alice.clients[0].lines, [])

    def test_encryption_failure_never_falls_back_to_plaintext(self):
        self.establish()
        session = self.alice.module.sessions["bob"]

        def explode(_text):
            raise RuntimeError("simulated failure inside the protocol")

        session.send = explode
        result = self.alice.send("bob", "must not leak")
        self.assertEqual(result, fake_znc.HALT)
        self.assertEqual(self.alice.drain_wire(), [])
        self.assertTrue(any("NOT sent" in line
                            for line in self.alice.drain_module()))

    def test_decryption_failure_still_shows_something(self):
        self.establish()
        session = self.bob.module.sessions["alice"]

        def explode(_text):
            raise RuntimeError("simulated failure inside the protocol")

        session.receive = explode
        shown = self.bob.deliver("alice", "?OTR:AAQD.")
        self.assertIsNotNone(shown, "incoming path must fail open")

    def test_session_follows_a_renamed_peer(self):
        self.establish()
        self.bob.network.SetCurNick("bobby")
        self.alice.module.OnNick(fake_znc.Nick("bob"),
                                 fake_znc.String("bobby").s, [])
        self.assertIn("bobby", self.alice.module.sessions)
        self.assertNotIn("bob", self.alice.module.sessions)

        # The renamed peer can still be talked to over the same session.
        self.alice.send("bobby", "still you?")
        shown = []
        for line in self.alice.drain_wire():
            match = PRIVMSG.match(line)
            self.assertEqual(match.group(1), "bobby")
            self.assertNotIn("still you?", match.group(2))
            delivered = self.bob.deliver("alice", match.group(2))
            if delivered is not None:
                shown.append(delivered)
        self.assertEqual(shown, ["still you?"])

    # -- recovering from a broken handshake ---------------------------------

    def test_restarting_after_our_own_nick_change_still_works(self):
        """The reported failure: start, rename, start again -> Auth-R failed.

        Our own nick goes into the handshake transcript, so a session created
        under the old nick computes something the peer cannot match.
        """
        self.alice.command("start bob")
        self.alice.drain_wire()                 # bob never answers the first

        self.alice.network.SetCurNick("alice2")
        self.alice.module.OnNick(fake_znc.Nick("alice"), "alice2", [])

        self.alice.drain_module()
        self.alice.command("start bob")
        self.assertEqual(self.alice.module.sessions["bob"].our_id,
                         "testnet/alice2")

        # Drive the handshake with bob seeing the new nick, as he would.
        for _ in range(6):
            moved = False
            for line in self.alice.drain_wire():
                match = PRIVMSG.match(line)
                self.bob.deliver("alice2", match.group(2))
                moved = True
            for line in self.bob.drain_wire():
                match = PRIVMSG.match(line)
                self.alice.deliver("bob", match.group(2))
                moved = True
            if not moved:
                break

        output = " ".join(self.alice.drain_module())
        self.assertNotIn("failed", output.lower(), output)
        self.assertTrue(self.alice.module.sessions["bob"].is_encrypted())

    def test_authentication_failure_unwedges_the_session(self):
        """The reported error itself: the session must not stay stuck.

        Reproduced by desynchronising the handshake identities, which is what
        a nick change used to do.
        """
        self.alice.command("start bob")
        session = self.alice.module.sessions["bob"]
        session.our_id = "testnet/somebody-else"

        self.wire.pump()
        output = " ".join(self.alice.drain_module())
        self.assertIn("Auth-R authentication failed", output)

        # Previously this stayed in waiting_auth_r and queued forever.
        self.assertEqual(session.state, "start")
        self.assertEqual(self.alice.send("bob", "does this go out?"),
                         fake_znc.CONTINUE)

    def test_garbage_cannot_be_used_to_reset_a_handshake(self):
        """A malformed message is not proof of anything, so it decides nothing.

        Letting any passer-by unwind a handshake by sending junk would hand
        them a cheap downgrade to plaintext; the timeout is what clears a
        handshake that genuinely cannot finish.
        """
        self.alice.command("start bob")
        self.alice.drain_wire()
        session = self.alice.module.sessions["bob"]

        self.alice.deliver("bob", "?OTR:AAQ2.")
        self.assertEqual(session.state, "waiting_auth_r")

    def test_a_stalled_handshake_times_out(self):
        self.alice.command("start bob")
        self.alice.drain_wire()
        session = self.alice.module.sessions["bob"]

        self.alice.send("bob", "typed while waiting")
        self.assertEqual(session.state, "waiting_auth_r")
        self.assertEqual(self.alice.drain_wire(), [], "must not go out clear")

        session.last_activity -= 10000
        self.alice.module.expire_sessions()

        self.assertEqual(session.state, "start")
        output = " ".join(self.alice.drain_module())
        self.assertIn("timed out", output)
        self.assertIn("typed while waiting", output,
                      "the user must be told which messages never went out")

    def test_finish_clears_a_stuck_handshake(self):
        self.alice.command("start bob")
        self.alice.drain_wire()
        self.alice.drain_module()

        self.alice.command("finish bob")
        self.assertEqual(self.alice.module.sessions["bob"].state, "start")
        output = " ".join(self.alice.drain_module())
        self.assertIn("Abandoned", output)

    def test_handshake_name_comes_from_the_server_not_zncs_label(self):
        """Two people who label the network differently must still agree."""
        alice = Endpoint("alice", network="my-znc-label",
                         isupport={"NETWORK": "Libera.Chat"})
        bob = Endpoint("bob", network="totally-different-label",
                       isupport={"NETWORK": "Libera.Chat"})
        self.addCleanup(alice.destroy)
        self.addCleanup(bob.destroy)

        wire = Wire(alice, bob)
        alice.command("start bob")
        wire.pump()

        self.assertEqual(alice.module.sessions["bob"].our_id,
                         "libera.chat/alice")
        self.assertTrue(alice.module.sessions["bob"].is_encrypted(),
                        " ".join(alice.drain_module()))

        # ...while storage still keys off ZNC's own stable label.
        self.assertIsNotNone(
            alice.module.store.get_fingerprint("my-znc-label", "bob"))

    def test_handshake_name_can_be_overridden(self):
        self.alice.command("network Libera.Chat")
        self.assertEqual(self.alice.peer_id_for("bob"), "libera.chat/alice")
        self.alice.command("network auto")
        self.assertEqual(self.alice.peer_id_for("bob"), "testnet/alice")

    def test_status_shows_the_handshake_identities(self):
        self.establish()
        self.alice.drain_module()
        self.alice.command("status bob")
        output = " ".join(self.alice.drain_module())
        self.assertIn("testnet/alice", output)
        self.assertIn("testnet/bob", output)

    def test_quit_closes_the_session(self):
        self.establish()
        self.alice.module.OnQuit(fake_znc.Nick("bob"),
                                 fake_znc.String("bye").s, [])
        self.assertNotIn("bob", self.alice.module.sessions)

    # -- verification -------------------------------------------------------

    def test_smp_with_a_matching_secret_verifies_the_peer(self):
        self.establish()
        self.alice.command("auth bob hunter2")
        self.wire.pump()
        self.bob.command("respond alice hunter2")
        self.wire.pump()

        entry = self.alice.module.store.get_fingerprint("testnet", "bob")
        self.assertTrue(entry["trusted"], "alice should trust bob")
        entry = self.bob.module.store.get_fingerprint("testnet", "alice")
        self.assertTrue(entry["trusted"], "bob should trust alice")

    def test_smp_with_a_mismatched_secret_fails(self):
        self.establish()
        self.alice.command("auth bob hunter2")
        self.wire.pump()
        self.bob.command("respond alice wrong-secret")
        self.wire.pump()

        entry = self.alice.module.store.get_fingerprint("testnet", "bob")
        self.assertFalse(entry["trusted"])
        self.assertTrue(any("FAILED" in line
                            for line in self.alice.drain_module()))

    def test_smp_works_when_the_peer_who_did_not_start_authenticates(self):
        """The reported failure: 'auth' stalls and messages go unreadable.

        Whoever answers the handshake holds a sending ratchet whose public
        keys have never been on the wire.  Rotating it away on the first
        reply stranded the peer, so SMP -- which sets the flag that makes an
        undecryptable message silent -- simply stopped, and the first ordinary
        message after it reported an authentication failure.
        """
        self.establish()
        self.bob.command("auth alice hunter2")
        self.wire.pump()
        self.alice.command("respond bob hunter2")
        self.wire.pump()

        entry = self.bob.module.store.get_fingerprint("testnet", "alice")
        self.assertTrue(entry["trusted"], "bob should trust alice")
        entry = self.alice.module.store.get_fingerprint("testnet", "bob")
        self.assertTrue(entry["trusted"], "alice should trust bob")

    def test_the_peer_who_did_not_start_may_speak_first(self):
        """Same root cause, reached without SMP: reply after being spoken to."""
        self.establish()
        self.alice.drain_module()
        self.bob.drain_module()

        self.bob.send("alice", "you there?")
        self.wire.pump()
        self.alice.send("bob", "i am here")
        self.wire.pump()

        self.assertEqual(self.wire.shown_to(self.alice), ["you there?"])
        self.assertEqual(self.wire.shown_to(self.bob), ["i am here"])
        for line in self.alice.drain_module() + self.bob.drain_module():
            self.assertNotIn("Unreadable", line)

    def test_trust_command_marks_a_fingerprint_verified(self):
        self.establish()
        self.alice.command("trust bob")
        entry = self.alice.module.store.get_fingerprint("testnet", "bob")
        self.assertTrue(entry["trusted"])
        self.alice.command("distrust bob")
        entry = self.alice.module.store.get_fingerprint("testnet", "bob")
        self.assertFalse(entry["trusted"])

    def test_fingerprints_survive_a_reload(self):
        self.establish()
        self.alice.command("trust bob")
        path = self.alice.module.GetSavePath()

        reloaded = OTRModule()
        reloaded._network = self.alice.network
        reloaded._save_path = path
        reloaded.OnLoad("", fake_znc.String())
        entry = reloaded.store.get_fingerprint("testnet", "bob")
        self.assertTrue(entry["trusted"])

    # -- policy -------------------------------------------------------------

    def test_policy_never_leaves_messages_alone(self):
        self.alice.command("policy never bob")
        self.assertEqual(self.alice.send("bob", "in the clear"),
                         fake_znc.CONTINUE)
        self.wire.pump()
        self.assertIn("in the clear", self.wire.payloads())

    def test_policy_always_refuses_to_send_plaintext(self):
        self.alice.command("policy always bob")
        self.alice.send("bob", "top secret")
        self.wire.pump()
        for payload in self.wire.payloads():
            self.assertNotIn("top secret", payload)

    def test_policy_always_delivers_once_encryption_is_up(self):
        self.alice.command("policy always bob")
        self.alice.send("bob", "queued until ready")
        self.wire.pump(rounds=20)
        self.assertEqual(self.wire.shown_to(self.bob), ["queued until ready"])

    def test_channels_are_left_alone(self):
        self.assertEqual(self.alice.send("#chan", "hi all"),
                         fake_znc.CONTINUE)

    # -- session lifecycle --------------------------------------------------

    def test_finish_ends_the_conversation_on_both_sides(self):
        self.establish()
        self.alice.command("finish bob")
        self.wire.pump()
        self.assertFalse(self.alice.module.sessions["bob"].is_encrypted())
        self.assertFalse(self.bob.module.sessions["alice"].is_encrypted())

    def test_status_reports_the_state(self):
        self.establish()
        self.alice.drain_module()
        self.alice.command("status bob")
        output = " ".join(self.alice.drain_module())
        self.assertIn("encrypted", output)

    def test_keygen_replaces_the_long_term_key(self):
        self.establish()
        before = self.alice.module.store.account("testnet").fingerprint()
        self.alice.command("keygen")
        after = self.alice.module.store.account("testnet").fingerprint()
        self.assertNotEqual(before, after)

    def test_help_lists_commands(self):
        self.alice.command("help")
        output = "\n".join(self.alice.drain_module())
        for command in ("start", "finish", "auth", "trust", "policy"):
            self.assertIn(command, output)


if __name__ == "__main__":
    unittest.main()
