#!/usr/bin/env bash
set -Eeuo pipefail

APP_NAME="linuxlens"
INSTALL_PATH="/usr/local/bin/linuxlens"
SERVICE_PATH="/etc/systemd/system/linuxlens.service"
CONFIG_DIR="/etc/linuxlens"
ENV_PATH="/etc/linuxlens/linuxlens.env"
LEGACY_DROPIN="/etc/systemd/system/linuxlens.service.d/override.conf"
PORT="9070"

say() { printf 'LinuxLens: %s\n' "$*"; }
fail() { printf 'LinuxLens installer: %s\n' "$*" >&2; exit 1; }

if [[ "$(uname -s)" != "Linux" ]]; then
  fail "This installer must run on the Linux server you want to monitor."
fi
if [[ "$(id -u)" -ne 0 ]]; then
  fail "Run it with sudo, for example: sudo ./install.sh"
fi
if ! command -v systemctl >/dev/null 2>&1; then
  fail "systemd is required. This installer supports systemd-based Linux servers such as Ubuntu and Debian."
fi
SOURCE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
HAS_SOURCE=false
if [[ -f "$SOURCE_DIR/go.mod" && -d "$SOURCE_DIR/cmd/linuxlens" ]]; then
  HAS_SOURCE=true
fi

REPO="${1:-}"
if [[ -z "$REPO" ]]; then
  REMOTE_URL="$(git -C "$SOURCE_DIR" remote get-url origin 2>/dev/null || true)"
  case "$REMOTE_URL" in
    https://github.com/*) REPO="${REMOTE_URL#https://github.com/}" ;;
    git@github.com:*) REPO="${REMOTE_URL#git@github.com:}" ;;
    ssh://git@github.com/*) REPO="${REMOTE_URL#ssh://git@github.com/}" ;;
    *) fail "Could not detect the GitHub repository. Pass it as OWNER/REPOSITORY, for example: sudo ./install.sh Cipl2026/linuxlens" ;;
  esac
  REPO="${REPO%.git}"
fi

if [[ ! "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
  fail "Repository must be written as OWNER/REPOSITORY."
fi

case "$(uname -m)" in
  x86_64|amd64) ASSET="linuxlens-linux-amd64" ;;
  aarch64|arm64) ASSET="linuxlens-linux-arm64" ;;
  *) fail "Unsupported CPU architecture: $(uname -m). LinuxLens currently provides amd64 and arm64 builds." ;;
esac

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

if [[ "$HAS_SOURCE" == true ]]; then
  GO_BIN="$(command -v go || true)"
  GO_VERSION=""
  if [[ -n "$GO_BIN" ]]; then
    GO_VERSION="$("$GO_BIN" version | awk '{print $3}' | sed 's/^go//')"
  fi
  GO_MAJOR="${GO_VERSION%%.*}"
  GO_REST="${GO_VERSION#*.}"
  GO_MINOR="${GO_REST%%.*}"
  if [[ ! "$GO_MAJOR" =~ ^[0-9]+$ || ! "$GO_MINOR" =~ ^[0-9]+$ ]] || (( GO_MAJOR < 1 || (GO_MAJOR == 1 && GO_MINOR < 22) )); then
    case "$ASSET" in
      *-amd64) GO_ARCH="amd64" ;;
      *-arm64) GO_ARCH="arm64" ;;
    esac
    if ! command -v curl >/dev/null 2>&1; then
      if command -v apt-get >/dev/null 2>&1; then
        say "curl is missing; installing it to fetch the temporary Go build tool..."
        export DEBIAN_FRONTEND=noninteractive
        apt-get update
        apt-get install -y curl
      else
        fail "curl is required to download the temporary Go build tool."
      fi
    fi
    if ! command -v curl >/dev/null 2>&1 || ! command -v tar >/dev/null 2>&1; then
      fail "curl and tar are required to download and unpack Go."
    fi
    GO_TARBALL="go1.22.12.linux-${GO_ARCH}.tar.gz"
    say "Go ${GO_VERSION:-not installed} is too old; downloading temporary Go 1.22.12 for this build..."
    if ! curl --fail --location --silent --show-error "https://go.dev/dl/${GO_TARBALL}" --output "$TMP_DIR/$GO_TARBALL"; then
      fail "Could not download the Go build tool from go.dev."
    fi
    tar -xzf "$TMP_DIR/$GO_TARBALL" -C "$TMP_DIR"
    GO_BIN="$TMP_DIR/go/bin/go"
    GO_VERSION="$("$GO_BIN" version | awk '{print $3}' | sed 's/^go//')"
  fi

  say "Building LinuxLens from the checked-out source with Go ${GO_VERSION}..."
  if ! (cd "$SOURCE_DIR" && "$GO_BIN" build -trimpath -ldflags='-s -w' -o "$TMP_DIR/linuxlens" ./cmd/linuxlens); then
    fail "Could not build LinuxLens from source."
  fi
else
  if ! command -v curl >/dev/null 2>&1; then
    fail "curl is required to download a release. Install curl with your Linux package manager, or clone the repository and run this installer from there."
  fi
  DOWNLOAD_URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
  say "Downloading ${ASSET} from ${REPO}..."
  if ! curl --fail --location --silent --show-error "$DOWNLOAD_URL" --output "$TMP_DIR/linuxlens"; then
    fail "Could not download the latest release asset. Confirm a GitHub Release exists and contains ${ASSET}."
  fi
fi
chmod 0755 "$TMP_DIR/linuxlens"
install -o root -g root -m 0755 "$TMP_DIR/linuxlens" "$INSTALL_PATH"

# Older LinuxLens installs used a dashboard token. The current dashboard has no
# sign-in, so remove only the app's old generated token and matching systemd override.
if [[ -f "$LEGACY_DROPIN" ]] && grep -qE 'LINUXLENS_TOKEN|/etc/linuxlens/linuxlens\.env' "$LEGACY_DROPIN"; then
  rm -f "$LEGACY_DROPIN"
  rmdir "$(dirname "$LEGACY_DROPIN")" 2>/dev/null || true
fi
rm -f "$ENV_PATH"
rmdir "$CONFIG_DIR" 2>/dev/null || true

cat > "$SERVICE_PATH" <<'UNIT'
[Unit]
Description=LinuxLens server monitoring
After=network.target

[Service]
Type=simple
DynamicUser=yes
ExecStart=/usr/local/bin/linuxlens -listen 0.0.0.0:9070
SupplementaryGroups=systemd-journal adm
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
UMask=0077

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
if systemctl is-active --quiet "$APP_NAME.service"; then
  systemctl restart "$APP_NAME.service"
else
  systemctl enable --now "$APP_NAME.service"
fi

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
  if ufw allow "$PORT/tcp" >/dev/null; then
    say "Allowed TCP port ${PORT} through UFW."
  else
    say "Could not update UFW. Allow inbound TCP port ${PORT} in your firewall."
  fi
fi

say "Installed and started as a systemd service."
say "Check status with: sudo systemctl status linuxlens --no-pager"
say "Open http://YOUR_SERVER_PUBLIC_IP:${PORT} in your browser."
say "If your cloud provider has a network firewall, allow inbound TCP port ${PORT} there too."
say "There is no dashboard username or password. Limit port ${PORT} to your own IP in the cloud firewall."
say "The service runs with restricted permissions and journal access for SSH login history."
