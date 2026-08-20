#!/bin/bash
# Install the OTRv4 module into ZNC's per-user module directory.
set -euo pipefail

SOURCE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ZNC_DIR="${ZNC_DIR:-$HOME/.znc}"
TARGET="$ZNC_DIR/modules"

if [ ! -d "$ZNC_DIR" ]; then
    echo "No ZNC data directory at $ZNC_DIR." >&2
    echo "Run 'znc --makeconf' first, or set ZNC_DIR." >&2
    exit 1
fi

mkdir -p "$TARGET"
rm -rf "$TARGET/otr4"
cp -r "$SOURCE/otr4" "$TARGET/otr4"
find "$TARGET/otr4" -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true
chmod 700 "$TARGET/otr4"

echo "Installed to $TARGET/otr4"
echo
echo "In ZNC, as the user who should have OTR:"
echo "  /msg *status LoadMod modpython"
echo "  /msg *status LoadMod otr4          (per network: /znc LoadMod otr4)"
echo "  /msg *otr4 help"
