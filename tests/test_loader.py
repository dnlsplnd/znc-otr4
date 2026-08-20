"""Prove the module loads the way ZNC will actually load it.

ZNC's modpython does not put a module's directory on `sys.path`.  It imports
modules as `znc_modules.<name>` through a custom meta path finder, and that
finder resolves a package's submodules by looking at the *top level* module's
directory (it indexes `parts[1]`, never the immediate parent).  The practical
consequence is that a module may be a package with submodules directly inside
it, but a package nested one level deeper cannot be imported at all.

That is why the protocol modules sit flat next to `__init__.py` instead of in
an `otr4lib/` sub-package.  This test runs ZNC's own finder -- the real code,
lifted out of the installed `znc.py` -- to make sure that stays true.
"""

import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.dirname(HERE)

# Where the modpython support files live once znc-modpython is installed.
ZNC_PY_CANDIDATES = [
    "/usr/lib64/znc/modpython/znc.py",
    "/usr/lib/znc/modpython/znc.py",
    os.environ.get("ZNC_MODPYTHON_PY", ""),
]


def find_znc_py():
    for path in ZNC_PY_CANDIDATES:
        if path and os.path.exists(path):
            return path
    return None


def extract_finder(source):
    """Pull ZNC's loader and finder out of znc.py without importing it.

    Importing znc.py outright would drag in the compiled `_znc_core`
    extension, which only resolves inside a running ZNC.  The finder itself
    depends on nothing but the standard library.
    """
    start = source.index("class ZNCModuleLoader")
    end = source.index("sys.meta_path.append(ZNCModuleFinder())")
    return source[start:end]


class FakeCModules:
    """Stands in for ZNC's module directory registry."""

    dirs = []

    @staticmethod
    def GetModDirs():
        return list(FakeCModules.dirs)


@unittest.skipIf(find_znc_py() is None,
                 "znc-modpython is not installed; nothing to test against")
class LoaderTest(unittest.TestCase):

    def setUp(self):
        with open(find_znc_py(), encoding="utf-8") as handle:
            source = handle.read()
        namespace = {
            "os": os, "re": re, "sys": sys,
            "importlib": __import__("importlib"),
            "CModules": FakeCModules,
        }
        for sub in ("abc", "machinery", "util"):
            __import__("importlib." + sub)
        exec(compile(extract_finder(source), find_znc_py(), "exec"), namespace)

        self.loader_cls = namespace["ZNCModuleLoader"]
        self.finder = namespace["ZNCModuleFinder"]()
        FakeCModules.dirs = [(PROJECT, "/nonexistent-datadir")]

        # A stand-in for the `znc` module the real one imports at the top.
        sys.modules.setdefault("znc", _fake_znc_module())
        sys.meta_path.insert(0, self.finder)
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        sys.meta_path.remove(self.finder)
        for name in [n for n in sys.modules if n.startswith("znc_modules")]:
            del sys.modules[name]

    def test_module_imports_as_znc_would_import_it(self):
        import importlib
        module = importlib.import_module("znc_modules.otr4")

        # ZNC rejects anything it did not load through its own loader; a
        # directory without __init__.py ends up on _NamespaceLoader instead.
        self.assertIsInstance(module.__loader__, self.loader_cls)

        # ZNC looks up a class named after the module.
        self.assertIn("otr4", module.__dict__)
        self.assertTrue(isinstance(module.__dict__["otr4"], type))

    def test_protocol_submodules_resolve(self):
        import importlib
        importlib.import_module("znc_modules.otr4")
        for name in ("crypto", "ed448", "proto", "profile", "ratchet",
                     "ringsig", "smp", "store", "session"):
            with self.subTest(submodule=name):
                importlib.import_module("znc_modules.otr4." + name)

    def test_a_nested_package_would_not_have_worked(self):
        """Guard the reason for the flat layout, so nobody re-nests it."""
        import importlib
        importlib.import_module("znc_modules.otr4")
        nested = os.path.join(PROJECT, "otr4", "otr4lib")
        if not os.path.isdir(nested):
            self.skipTest("no nested package present, which is the point")
        with self.assertRaises(ImportError):
            importlib.import_module("znc_modules.otr4.otr4lib.crypto")


def _fake_znc_module():
    import types
    module = types.ModuleType("znc")

    class Module:
        pass

    class Timer:
        pass

    class CModInfo:
        NetworkModule = 1

    module.Module = Module
    module.Timer = Timer
    module.CModInfo = CModInfo
    module.CONTINUE, module.HALT = 0, 1
    module.HALTMODS, module.HALTCORE = 2, 3
    return module


if __name__ == "__main__":
    unittest.main()
