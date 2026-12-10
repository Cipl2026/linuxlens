#!/usr/bin/env bash
set -Eeuo pipefail

APP_NAME="linuxlens"
INSTALL_PATH="/usr/local/bin/linuxlens"
SERVICE_PATH="/etc/systemd/system/linuxlens.service"
CONFIG_DIR="/etc/linuxlens"
ENV_PATH="/etc/linuxlens/linuxlens.env"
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
  if ! command -v go >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
      say "Go is missing; installing the Ubuntu/Debian Go package..."
      export DEBIAN_FRONTEND=noninteractive
      apt-get update
      apt-get install -y golang-go
    else
      fail "Go 1.22 or newer is needed to build this checkout. Install Go, or use the published-release installer command."
    fi
  fi

  if ! command -v go >/dev/null 2>&1; then
    fail "Go installation did not complete."
  fi
  GO_VERSION="$(go version | awk '{print $3}' | sed 's/^go//')"
  GO_MAJOR="${GO_VERSION%%.*}"
  GO_REST="${GO_VERSION#*.}"
  GO_MINOR="${GO_REST%%.*}"
  if [[ ! "$GO_MAJOR" =~ ^[0-9]+$ || ! "$GO_MINOR" =~ ^[0-9]+$ ]] || (( GO_MAJOR < 1 || (GO_MAJOR == 1 && GO_MINOR < 22) )); then
    fail "Go 1.22 or newer is required, but this server has Go ${GO_VERSION}. Install a newer Go version or use a published release."
  fi

  say "Building LinuxLens from the checked-out source with Go ${GO_VERSION}..."
  if ! (cd "$SOURCE_DIR" && go build -trimpath -ldflags='-s -w' -o "$TMP_DIR/linuxlens" ./cmd/linuxlens); then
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

install -d -o root -g root -m 0750 "$CONFIG_DIR"
TOKEN=""
if [[ -f "$ENV_PATH" ]]; then
  TOKEN="$(sed -n 's/^LINUXLENS_TOKEN=//p' "$ENV_PATH" | head -n 1)"
fi
if [[ ${#TOKEN} -lt 24 ]]; then
  TOKEN="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
  printf 'LINUXLENS_TOKEN=%s\n' "$TOKEN" > "$TMP_DIR/linuxlens.env"
  install -o root -g root -m 0600 "$TMP_DIR/linuxlens.env" "$ENV_PATH"
fi

cat > "$SERVICE_PATH" <<'UNIT'
[Unit]
Description=LinuxLens server monitoring
After=network.target

[Service]
Type=simple
DynamicUser=yes
EnvironmentFile=/etc/linuxlens/linuxlens.env
ExecStart=/usr/local/bin/linuxlens -listen 0.0.0.0:9070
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
say "Dashboard username: linuxlens"
say "Dashboard password/token (save this): ${TOKEN}"
say "If your cloud provider has a network firewall, allow inbound TCP port ${PORT} there too."
say "For public internet access, use HTTPS in front of this HTTP service; the token is not encrypted by plain HTTP."
say "The service runs with restricted permissions; SSH journal and web log readings may show as unavailable."
