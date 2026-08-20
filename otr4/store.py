"""On-disk state: long-term keys, known fingerprints and per-peer policy.

Keys live in `keys.json` with 0600 permissions; everything else is public
information and lives in `fingerprints.json` and `config.json`.
"""

import base64
import json
import os
import tempfile

from . import proto, session as session_mod

DEFAULT_DIR = "~/.config/hexchat/otr4"

# Per-peer policy names.
POLICY_MANUAL = "manual"                # only encrypt when asked
POLICY_OPPORTUNISTIC = "opportunistic"  # advertise with whitespace tags
POLICY_ALWAYS = "always"                # never send plaintext
POLICY_NEVER = "never"                  # OTR disabled for this peer
POLICIES = (POLICY_MANUAL, POLICY_OPPORTUNISTIC, POLICY_ALWAYS, POLICY_NEVER)

DEFAULT_POLICY = POLICY_MANUAL


def policy_flags(name):
    """Translate a policy name into the flags a Session understands."""
    return {
        "require_encryption": name == POLICY_ALWAYS,
        "send_whitespace_tag": name in (POLICY_OPPORTUNISTIC, POLICY_ALWAYS),
        "whitespace_start_ake": name != POLICY_NEVER,
        "pad_messages": True,
    }


class Store:
    """Reads and writes the plugin's persistent state."""

    def __init__(self, base_dir=None):
        self.base_dir = os.path.expanduser(base_dir or DEFAULT_DIR)
        os.makedirs(self.base_dir, mode=0o700, exist_ok=True)
        self._keys = self._load("keys.json")
        self._fingerprints = self._load("fingerprints.json")
        self._config = self._load("config.json")
        self._accounts = {}

    # -- file helpers -------------------------------------------------------

    def _path(self, name):
        return os.path.join(self.base_dir, name)

    def _load(self, name):
        try:
            with open(self._path(name), "r", encoding="utf-8") as handle:
                return json.load(handle)
        except (FileNotFoundError, ValueError):
            return {}

    def _save(self, name, data, private=False):
        """Write atomically so an interrupted save cannot corrupt the file."""
        path = self._path(name)
        handle = tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=self.base_dir,
            prefix=name, suffix=".tmp", delete=False)
        try:
            with handle:
                json.dump(data, handle, indent=2, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(handle.name, 0o600 if private else 0o644)
            os.replace(handle.name, path)
        except BaseException:
            try:
                os.unlink(handle.name)
            except OSError:
                pass
            raise

    # -- accounts -----------------------------------------------------------

    def account(self, account_id):
        """Return the Account for `account_id`, creating and saving if new."""
        if account_id in self._accounts:
            return self._accounts[account_id]

        entry = self._keys.get(account_id)
        if entry is None:
            account = session_mod.Account.generate()
            self._keys[account_id] = {
                "sym_key": base64.b64encode(account.sym_key).decode("ascii"),
                "forging_sym_key": base64.b64encode(
                    account.forging_sym_key).decode("ascii"),
                "instance_tag": account.instance_tag,
            }
            self._save("keys.json", self._keys, private=True)
        else:
            account = session_mod.Account(
                sym_key=base64.b64decode(entry["sym_key"]),
                forging_sym_key=base64.b64decode(entry["forging_sym_key"]),
                instance_tag=entry.get("instance_tag")
                or proto.generate_instance_tag(),
            )

        self._accounts[account_id] = account
        return account

    def forget_account(self, account_id):
        """Delete a long-term key. The next use generates a fresh one."""
        self._accounts.pop(account_id, None)
        if self._keys.pop(account_id, None) is not None:
            self._save("keys.json", self._keys, private=True)
            return True
        return False

    def has_account(self, account_id):
        return account_id in self._keys

    # -- fingerprints -------------------------------------------------------

    def _peer_key(self, account_id, peer_id):
        return "%s\t%s" % (account_id, peer_id)

    def record_fingerprint(self, account_id, peer_id, fingerprint):
        """Remember a peer's fingerprint. Returns (is_new, is_trusted)."""
        key = self._peer_key(account_id, peer_id)
        hexed = fingerprint.hex()
        entry = self._fingerprints.get(key)
        if entry is None:
            self._fingerprints[key] = {"fingerprint": hexed, "trusted": False}
            self._save("fingerprints.json", self._fingerprints)
            return True, False
        if entry["fingerprint"] != hexed:
            # A different key for a known peer: record it but never silently
            # inherit the old trust.
            entry["fingerprint"] = hexed
            entry["trusted"] = False
            self._save("fingerprints.json", self._fingerprints)
            return True, False
        return False, entry.get("trusted", False)

    def set_trust(self, account_id, peer_id, trusted):
        key = self._peer_key(account_id, peer_id)
        entry = self._fingerprints.get(key)
        if entry is None:
            return False
        entry["trusted"] = bool(trusted)
        self._save("fingerprints.json", self._fingerprints)
        return True

    def get_fingerprint(self, account_id, peer_id):
        return self._fingerprints.get(self._peer_key(account_id, peer_id))

    def forget_fingerprint(self, account_id, peer_id):
        key = self._peer_key(account_id, peer_id)
        if self._fingerprints.pop(key, None) is not None:
            self._save("fingerprints.json", self._fingerprints)
            return True
        return False

    def known_fingerprints(self, account_id=None):
        """List stored fingerprints as (account_id, peer_id, entry) tuples."""
        out = []
        for key, entry in sorted(self._fingerprints.items()):
            stored_account, _, peer = key.partition("\t")
            if account_id is None or stored_account == account_id:
                out.append((stored_account, peer, entry))
        return out

    # -- policy -------------------------------------------------------------

    def policy(self, account_id, peer_id):
        """The most specific policy configured for this peer."""
        policies = self._config.get("policies", {})
        return (
            policies.get(self._peer_key(account_id, peer_id))
            or policies.get(account_id)
            or policies.get("default")
            or DEFAULT_POLICY
        )

    def set_policy(self, name, account_id=None, peer_id=None):
        if name not in POLICIES:
            raise ValueError("unknown policy %r" % name)
        policies = self._config.setdefault("policies", {})
        if account_id is None:
            policies["default"] = name
        elif peer_id is None:
            policies[account_id] = name
        else:
            policies[self._peer_key(account_id, peer_id)] = name
        self._save("config.json", self._config)

    def get_option(self, name, default=None):
        return self._config.get("options", {}).get(name, default)

    def set_option(self, name, value):
        self._config.setdefault("options", {})[name] = value
        self._save("config.json", self._config)
