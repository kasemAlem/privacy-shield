#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOL=""
TARGET="$(pwd)"

usage() {
  cat <<'EOF'
Usage: ./scripts/install.sh --tool <antigravity|claude-code|cursor|mcp> [--target <workspace_dir>]

Deploys Privacy Shield adapters into any project workspace.
EOF
  exit "${1:-0}"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tool)   TOOL="${2:-}"; shift 2 ;;
    --target) TARGET="${2:-}"; shift 2 ;;
    -h|--help) usage 0 ;;
    *) echo "Unknown option: $1" >&2; usage 1 ;;
  esac
done

[[ -n "$TOOL" ]] || { echo "Error: --tool is required." >&2; usage 1; }
TARGET="$(cd "$TARGET" && pwd)"

mkdir -p "$TARGET/private-inbox" "$TARGET/.sanitized"

case "$TOOL" in
  antigravity)
    DEST="$TARGET/.agents/plugins/privacy-shield"
    mkdir -p "$DEST/hooks" "$DEST/skills/privacy-shield"
    cp "$REPO_ROOT/adapters/antigravity/plugin.json" "$DEST/plugin.json"
    cp "$REPO_ROOT/adapters/antigravity/hooks.json" "$DEST/hooks.json"
    cp "$REPO_ROOT/adapters/antigravity/hooks/"*.py "$DEST/hooks/"
    cp "$REPO_ROOT/adapters/antigravity/skills/privacy-shield/SKILL.md" "$DEST/skills/privacy-shield/SKILL.md"
    cp -r "$REPO_ROOT/privacy_shield" "$DEST/privacy_shield"
    cp -r "$REPO_ROOT/locales" "$DEST/locales"
    chmod +x "$DEST/hooks/"*.py
    echo "[OK] Installed Antigravity plugin -> $DEST"
    echo "     Initializing workspace config..."
    PYTHONPATH="$DEST" python3 -m privacy_shield init -w "$TARGET"
    ;;
  claude-code)
    DEST="$TARGET/.claude/privacy-shield"
    mkdir -p "$DEST"
    cp "$REPO_ROOT/adapters/claude-code/claude_hook.py" "$DEST/claude_hook.py"
    cp -r "$REPO_ROOT/privacy_shield" "$DEST/privacy_shield"
    cp -r "$REPO_ROOT/locales" "$DEST/locales"
    chmod +x "$DEST/claude_hook.py"
    sed "s|/path/to/privacy-shield/adapters/claude-code/claude_hook.py|$DEST/claude_hook.py|g" \
      "$REPO_ROOT/adapters/claude-code/settings.hooks.json" > "$DEST/settings.hooks.snippet.json"
    echo "[OK] Installed Claude Code hooks -> $DEST"
    echo "     Merge $DEST/settings.hooks.snippet.json into $TARGET/.claude/settings.json"
    ;;
  cursor)
    mkdir -p "$TARGET/.cursor/rules"
    cp "$REPO_ROOT/adapters/cursor/privacy-shield.mdc" "$TARGET/.cursor/rules/privacy-shield.mdc"
    echo "[OK] Installed Cursor rule -> $TARGET/.cursor/rules/privacy-shield.mdc"
    echo "     For prompt hooks, wire adapters/claude-code/claude_hook.py into .cursor/hooks.json"
    ;;
  mcp)
    echo "[OK] Add this block to your MCP host config (mcp_config.json / claude_desktop_config.json):"
    cat <<EOF
{
  "mcpServers": {
    "privacy-shield": {
      "command": "python3",
      "args": ["$REPO_ROOT/adapters/mcp/server.py"],
      "env": {
        "PRIVACY_SHIELD_WORKSPACE": "$TARGET"
      }
    }
  }
}
EOF
    ;;
  *)
    echo "Error: Unsupported tool '$TOOL'. Use antigravity, claude-code, cursor, or mcp." >&2
    exit 1
    ;;
esac
