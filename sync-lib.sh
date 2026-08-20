#!/bin/bash
# Refresh the vendored protocol implementation from the HexChat plugin.
#
# The protocol modules are shared verbatim with hexchat-otr4, where they live
# in an otr4lib/ package.  They cannot be a sub-package here: ZNC's modpython
# finder resolves a package's submodules against the top-level module
# directory, so anything nested two levels deep is unreachable.  Since those
# files already use relative imports, copying them flat is all that is needed.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UPSTREAM="${1:-$HOME/dev/hexchat-otr4/otr4lib}"

if [ ! -d "$UPSTREAM" ]; then
    echo "No otr4lib at $UPSTREAM. Pass its path as the first argument." >&2
    exit 1
fi

MODULES=(crypto ed448 proto profile ratchet ringsig smp store session)
for name in "${MODULES[@]}"; do
    if ! cmp -s "$UPSTREAM/$name.py" "$HERE/otr4/$name.py"; then
        echo "updating $name.py"
        cp "$UPSTREAM/$name.py" "$HERE/otr4/$name.py"
    fi
done

echo "In sync with $UPSTREAM"
