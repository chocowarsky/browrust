#!/bin/sh
set -eu

REPO="chocowarsky/browrust"
VERSION="${BROWRUST_VERSION:-latest}"
INSTALL_DIR="${BROWRUST_INSTALL_DIR:-$HOME/.local/bin}"
CLIENT="${BROWRUST_CLIENT:-auto}"
PROFILE="${BROWRUST_PROFILE:-default}"
NO_SETUP="${BROWRUST_NO_SETUP:-0}"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}-${ARCH}" in
    Linux-x86_64|Linux-amd64)
        ASSET="browrust-x86_64-unknown-linux-gnu.tar.gz"
        ;;
    Darwin-arm64|Darwin-aarch64)
        ASSET="browrust-aarch64-apple-darwin.tar.gz"
        ;;
    Darwin-x86_64)
        ASSET="browrust-x86_64-apple-darwin.tar.gz"
        ;;
    *)
        ASSET=""
        ;;
esac

mkdir -p "$INSTALL_DIR"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

INSTALLED=0

if [ -n "$ASSET" ]; then
    if [ "$VERSION" = "latest" ]; then
        API_URL="https://api.github.com/repos/$REPO/releases/latest"
    else
        API_URL="https://api.github.com/repos/$REPO/releases/tags/$VERSION"
    fi

    echo "==> Checking GitHub Releases ($API_URL)..."
    if RELEASE_JSON="$(curl --proto '=https' --tlsv1.2 -fsSL -H "User-Agent: browrust-installer" "$API_URL" 2>/dev/null)"; then
        DL_URL="$(printf '%s' "$RELEASE_JSON" | tr ',' '\n' | grep "browser_download_url" | grep "$ASSET" | head -n1 | sed 's/.*"https:/https:/;s/".*//')"
        SUM_URL="$(printf '%s' "$RELEASE_JSON" | tr ',' '\n' | grep "browser_download_url" | grep "SHA256SUMS.txt" | head -n1 | sed 's/.*"https:/https:/;s/".*//')"

        if [ -n "$DL_URL" ]; then
            echo "    Downloading $ASSET..."
            curl --proto '=https' --tlsv1.2 -fsSL "$DL_URL" -o "$TMP_DIR/$ASSET"

            if [ -n "$SUM_URL" ]; then
                curl --proto '=https' --tlsv1.2 -fsSL "$SUM_URL" -o "$TMP_DIR/SHA256SUMS.txt"
                EXPECTED="$(grep "$ASSET" "$TMP_DIR/SHA256SUMS.txt" | head -n1 | awk '{print $1}')"
                if [ -n "$EXPECTED" ]; then
                    if command -v sha256sum >/dev/null 2>&1; then
                        ACTUAL="$(sha256sum "$TMP_DIR/$ASSET" | awk '{print $1}')"
                    elif command -v shasum >/dev/null 2>&1; then
                        ACTUAL="$(shasum -a 256 "$TMP_DIR/$ASSET" | awk '{print $1}')"
                    else
                        ACTUAL=""
                    fi
                    if [ -n "$ACTUAL" ] && [ "$EXPECTED" != "$ACTUAL" ]; then
                        echo "ERROR: SHA-256 mismatch! Expected $EXPECTED, got $ACTUAL" >&2
                        exit 1
                    fi
                    [ -n "$ACTUAL" ] && echo "    SHA-256 verified OK."
                fi
            fi

            tar -xzf "$TMP_DIR/$ASSET" -C "$TMP_DIR"
            BIN_SRC="$(find "$TMP_DIR" -type f -name browrust | head -n1)"
            if [ -n "$BIN_SRC" ]; then
                install -m 0755 "$BIN_SRC" "$INSTALL_DIR/browrust"
                INSTALLED=1
            fi
        fi
    fi
fi

if [ "$INSTALLED" -eq 0 ]; then
    if command -v cargo >/dev/null 2>&1; then
        echo "    Falling back to 'cargo install --git https://github.com/$REPO --bin browrust'..."
        cargo install --git "https://github.com/$REPO" --bin browrust --locked
        if [ -f "$HOME/.cargo/bin/browrust" ]; then
            install -m 0755 "$HOME/.cargo/bin/browrust" "$INSTALL_DIR/browrust"
            INSTALLED=1
        fi
    else
        echo "ERROR: No prebuilt binary matched ($OS-$ARCH) and 'cargo' is not installed." >&2
        exit 1
    fi
fi

echo "==> Installed: $INSTALL_DIR/browrust"
case ":$PATH:" in
    *":$INSTALL_DIR:"*) ;;
    *)
        echo "    Note: add '$INSTALL_DIR' to your shell PATH (e.g. export PATH=\"$INSTALL_DIR:\$PATH\")."
        ;;
esac

if [ "$NO_SETUP" != "1" ]; then
    echo "==> Configuring AI client MCP + SKILL.md..."
    "$INSTALL_DIR/browrust" setup --client "$CLIENT" --profile "$PROFILE"
    echo "==> Running browrust doctor..."
    "$INSTALL_DIR/browrust" doctor --profile "$PROFILE"
fi
