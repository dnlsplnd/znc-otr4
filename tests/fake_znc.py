"""A stand-in for ZNC's `znc` module, enough to drive the OTR module offline.

Only the surface the OTR module actually touches is modelled, but it is
modelled with the same semantics ZNC has: `String` is mutable through `.s`
because ZNC passes message text by reference, and hook return values are the
same CONTINUE/HALT constants.
"""

import os
import tempfile

CONTINUE = 0
HALT = 1
HALTMODS = 2
HALTCORE = 3


class String:
    """ZNC's mutable string parameter."""

    def __init__(self, value=""):
        self.s = value

    def __str__(self):
        return self.s


class CModInfo:
    NetworkModule = 1
    UserModule = 2
    GlobalModule = 3


class Nick:
    def __init__(self, nick, ident="user", host="example.invalid"):
        self._nick = nick
        self._ident = ident
        self._host = host

    def GetNick(self):
        return self._nick

    def GetNickMask(self):
        return "%s!%s@%s" % (self._nick, self._ident, self._host)


class Client:
    """One attached IRC client."""

    def __init__(self, name, self_message=True):
        self.name = name
        self.lines = []
        self._self_message = self_message

    def PutClient(self, line):
        self.lines.append(line)

    def HasSelfMessage(self):
        return self._self_message


class IRCSock:
    """Only the ISUPPORT lookup the OTR module needs."""

    def __init__(self, isupport=None):
        self._isupport = isupport or {}

    def GetISupport(self, key, default=""):
        return self._isupport.get(key, default)


class Network:
    def __init__(self, name, nick, clients=None, isupport=None):
        self._name = name
        self._nick = nick
        self._clients = clients if clients is not None else []
        self._ircsock = IRCSock(isupport) if isupport is not None else None

    def GetIRCSock(self):
        return self._ircsock

    def GetName(self):
        return self._name

    def GetCurNick(self):
        return self._nick

    def SetCurNick(self, nick):
        self._nick = nick

    def GetIRCNick(self):
        return Nick(self._nick)

    def GetClients(self):
        return list(self._clients)

    def IsChan(self, name):
        return name[:1] in "#&!+"


class Timer:
    module = None

    def RunJob(self):
        pass


class Module:
    """The base ZNC hands to python modules."""

    def __init__(self):
        self._network = None
        self._client = None
        self._save_path = tempfile.mkdtemp(prefix="otr4-test-")
        self.module_out = []
        self.irc_out = []
        self.timers = []

    # -- what the real base provides ---------------------------------------

    def GetSavePath(self):
        return self._save_path

    def GetNetwork(self):
        return self._network

    def GetClient(self):
        return self._client

    def GetModName(self):
        return "otr4"

    def PutModule(self, line):
        self.module_out.append(line)

    def PutIRC(self, line):
        self.irc_out.append(line)

    def CreateTimer(self, timer_class, interval=10, cycles=1, label="",
                    description=""):
        timer = timer_class()
        self.timers.append(timer)
        return timer

    # -- default hook implementations --------------------------------------

    def OnLoad(self, args, message):
        return True

    def OnShutdown(self):
        pass


def install():
    """Register this module as `znc` so the OTR package can import it."""
    import sys
    sys.modules.setdefault("znc", sys.modules[__name__])
