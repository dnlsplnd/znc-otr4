"""Drive this ZNC module against the HexChat plugin it shares its code with.

The two share the protocol implementation but not the glue, and the glue is
where the participant identifiers come from -- the strings both ends bind into
the handshake transcript and must derive *identically*. That is exactly what
broke in practice, and no amount of testing either side alone would have
caught it, so this test runs both implementations against each other.

Skipped when hexchat-otr4 is not checked out beside this project.
"""

import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, PROJECT)

HEXCHAT_PROJECT = os.environ.get(
    "HEXCHAT_OTR4",
    os.path.join(os.path.dirname(PROJECT), "hexchat-otr4"))

import fake_znc

fake_znc.install()


def hexchat_available():
    return os.path.exists(os.path.join(HEXCHAT_PROJECT, "otr4.py"))


class HexChatSide:
    """The HexChat plugin, loaded with its own fake HexChat."""

    def __init__(self, nick, network, configdir, network_token=None):
        sys.path.insert(0, os.path.join(HEXCHAT_PROJECT, "tests"))
        sys.path.insert(0, HEXCHAT_PROJECT)
        import fake_hexchat

        self.hexchat = fake_hexchat.FakeHexchat(nick, network, configdir)
        self.nick = nick
        self.outbox = []
        # Capture the wire instead of delivering to another fake HexChat.
        self.hexchat.deliver_to_peers = lambda target, message: \
            self.outbox.append((target, message))

        with open(os.path.join(HEXCHAT_PROJECT, "otr4.py"),
                  encoding="utf-8") as handle:
            source = handle.read()
        self.globals = {"__name__": "__main__"}
        previous = sys.modules.get("hexchat")
        sys.modules["hexchat"] = self.hexchat
        try:
            exec(compile(source, "otr4.py", "exec"), self.globals)
        finally:
            if previous is None:
                del sys.modules["hexchat"]
            else:
                sys.modules["hexchat"] = previous

        if network_token:
            self.advertise(network_token)

    def advertise(self, value):
        """Feed the ISUPPORT reply a real server would send on connect."""
        self.globals["on_005"](
            [":irc.example.net", "005", self.nick, "NETWORK=%s" % value,
             "are supported by this server"], None, None)

    def command(self, line):
        previous = sys.modules.get("hexchat")
        sys.modules["hexchat"] = self.hexchat
        try:
            self.hexchat.run_command(line)
        finally:
            if previous is None:
                del sys.modules["hexchat"]
            else:
                sys.modules["hexchat"] = previous

    def deliver(self, sender, message):
        previous = sys.modules.get("hexchat")
        sys.modules["hexchat"] = self.hexchat
        try:
            self.hexchat.open_query(sender)
            self.hexchat.feed_privmsg(sender, self.nick, message)
        finally:
            if previous is None:
                del sys.modules["hexchat"]
            else:
                sys.modules["hexchat"] = previous

    def drain(self):
        out, self.outbox = self.outbox, []
        return [message for _target, message in out]

    def session_for(self, network, nick):
        return self.globals["sessions"].get((network.lower(), nick.lower()))


@unittest.skipUnless(hexchat_available(),
                     "hexchat-otr4 is not checked out beside this project")
class InteropTest(unittest.TestCase):

    def setUp(self):
        import test_module

        self.tmp = tempfile.mkdtemp(prefix="otr4-interop-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

        # Deliberately different local labels for the same network, which is
        # the normal case: ZNC calls it whatever you typed, HexChat calls it
        # whatever its server list says.
        self.znc = test_module.Endpoint(
            "alice", network="my-znc-label",
            isupport={"NETWORK": "Libera.Chat"})
        self.addCleanup(self.znc.destroy)

        self.hexchat = HexChatSide("bob", "LiberaChat-in-hexchat",
                                   os.path.join(self.tmp, "bob"),
                                   network_token="Libera.Chat")

    def pump(self, rounds=10):
        import test_module
        for _ in range(rounds):
            moved = False
            for line in self.znc.drain_wire():
                match = test_module.PRIVMSG.match(line)
                if match:
                    self.hexchat.deliver("alice", match.group(2))
                    moved = True
            for message in self.hexchat.drain():
                self.znc.deliver("bob", message)
                moved = True
            if not moved:
                return

    def test_both_sides_derive_the_same_handshake_identity(self):
        self.znc.command("start bob")
        self.pump()

        znc_session = self.znc.module.sessions["bob"]
        hexchat_session = self.hexchat.session_for("LiberaChat-in-hexchat",
                                                   "alice")
        self.assertIsNotNone(hexchat_session, "HexChat never saw a handshake")

        # The strings that go into the transcript, from opposite ends.
        self.assertEqual(znc_session.our_id, hexchat_session.their_id)
        self.assertEqual(znc_session.their_id, hexchat_session.our_id)
        self.assertEqual(znc_session.our_id, "libera.chat/alice")

    def test_handshake_completes_across_implementations(self):
        self.znc.command("start bob")
        self.pump()

        output = " ".join(self.znc.drain_module())
        self.assertNotIn("failed", output.lower(), output)
        self.assertTrue(self.znc.module.sessions["bob"].is_encrypted(), output)
        self.assertTrue(
            self.hexchat.session_for("LiberaChat-in-hexchat",
                                     "alice").is_encrypted())

    def test_a_message_crosses_from_znc_to_hexchat(self):
        self.znc.command("start bob")
        self.pump()

        secret = "does this actually work end to end"
        self.znc.send("bob", secret)
        for line in self.znc.module.irc_out:
            self.assertNotIn(secret, line)
        self.pump()

        shown = " ".join(" ".join(str(a) for a in args)
                         for _channel, _event, args
                         in self.hexchat.hexchat.printed)
        self.assertIn(secret, shown)

    def test_mismatched_network_names_are_diagnosable(self):
        """Without the shared derivation this is the failure users hit."""
        self.hexchat.command("/otr network something-else")
        self.znc.command("start bob")
        self.pump()

        znc_session = self.znc.module.sessions["bob"]
        self.assertNotEqual(znc_session.our_id,
                            self.hexchat.session_for(
                                "LiberaChat-in-hexchat", "alice").their_id)
        output = " ".join(self.znc.drain_module())
        self.assertIn("authentication failed", output)
        # ...and the session must not be left wedged by it.
        self.assertEqual(znc_session.state, "start")


if __name__ == "__main__":
    unittest.main()
