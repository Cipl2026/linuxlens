#!/usr/bin/env bash
# LinuxLens installer: installs or upgrades the read-only dashboard as a
# systemd service. By default it downloads a prebuilt, checksum-verified
# release binary, so Go and build tools are not needed.
#
#   curl -fsSL https://github.com/Cipl2026/linuxlens/releases/latest/download/install.sh -o install.sh
#   less install.sh            # read it first
#   sudo bash install.sh
#
# Run "sudo bash install.sh --help" for options.
set -Eeuo pipefail

DEFAULT_REPO="Cipl2026/linuxlens"
INSTALL_PATH="/usr/local/bin/linuxlens"
SERVICE_PATH="/etc/systemd/system/linuxlens.service"
CONFIG_DIR="/etc/linuxlens"
ENV_PATH="$CONFIG_DIR/linuxlens.env"
LEGACY_DROPIN="/etc/systemd/system/linuxlens.service.d/override.conf"
DEFAULT_PORT="9070"
# Go toolchain used only by --from-source when the local Go is missing or too old.
GO_FALLBACK_VERSION="1.27.5"

say() { printf 'LinuxLens: %s\n' "$*"; }
warn() { printf 'LinuxLens: WARNING: %s\n' "$*" >&2; }
fail() { printf 'LinuxLens installer: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: sudo bash install.sh [options]

Install or upgrade:
  --version vX.Y.Z      install a specific release (default: latest)
  --from-source         build from this source checkout instead of downloading
  --repo OWNER/REPO     GitHub repository to download from (default: Cipl2026/linuxlens)

Who can open the dashboard (saved in /etc/linuxlens/linuxlens.env):
  --listen ADDR:PORT    127.0.0.1:9070 (SSH tunnel only), 100.x.y.z:9070
                        (Tailscale only) or 0.0.0.0:9070 (all interfaces)
  --allow LIST          client IPs/CIDRs allowed, comma separated,
                        e.g. 203.0.113.5,100.64.0.0/10
  --allowed-hosts LIST  extra host names for the address bar (DNS names)
  --insecure-public     explicitly allow a non-loopback listener with no
                        sign-in or IP allow list (unsafe)
  --open-firewall       add UFW/firewalld rules for the --allow addresses only
  -y, --yes             do not ask questions (keeps existing settings; a new
                        install listens on 127.0.0.1 unless --listen is set)

Remove:
  --uninstall           stop and remove the service and binary
  --purge               with --uninstall, also remove /etc/linuxlens

Without options on a new install, the installer asks how the dashboard
should be reachable. Upgrades keep your existing settings.
EOF
}

REPO=""
VERSION="latest"
FROM_SOURCE=false
LISTEN=""
ALLOW=""
ALLOW_SET=false
ALLOWED_HOSTS=""
ALLOWED_HOSTS_SET=false
INSECURE_PUBLIC=false
OPEN_FIREWALL=false
ASSUME_YES=false
UNINSTALL=false
PURGE=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="${2:?--version needs a value}"; shift 2 ;;
    --from-source) FROM_SOURCE=true; shift ;;
    --repo) REPO="${2:?--repo needs OWNER/REPO}"; shift 2 ;;
    --listen) LISTEN="${2:?--listen needs ADDR:PORT}"; shift 2 ;;
    --allow) ALLOW="${2-}"; ALLOW_SET=true; shift 2 ;;
    --allowed-hosts) ALLOWED_HOSTS="${2-}"; ALLOWED_HOSTS_SET=true; shift 2 ;;
    --insecure-public) INSECURE_PUBLIC=true; shift ;;
    --open-firewall) OPEN_FIREWALL=true; shift ;;
    -y|--yes) ASSUME_YES=true; shift ;;
    --uninstall) UNINSTALL=true; shift ;;
    --purge) PURGE=true; shift ;;
    -h|--help) usage; exit 0 ;;
    */*) REPO="$1"; shift ;; # older usage: sudo ./install.sh OWNER/REPO
    *) usage >&2; fail "Unknown option: $1" ;;
  esac
done

[[ "$(uname -s)" == "Linux" ]] || fail "This installer must run on the Linux server you want to monitor."
[[ "$(id -u)" -eq 0 ]] || fail "Run it with sudo, for example: sudo bash install.sh"
command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]] || fail "systemd is required (Ubuntu, Debian, RHEL, Rocky, Alma, Fedora, Amazon Linux, Arch, openSUSE...)."

# ---------------------------------------------------------------- uninstall
if [[ "$UNINSTALL" == true ]]; then
  systemctl disable --now linuxlens.service 2>/dev/null || true
  rm -f "$SERVICE_PATH" "$INSTALL_PATH"
  rm -rf /etc/systemd/system/linuxlens.service.d
  systemctl daemon-reload
  if [[ "$PURGE" == true ]]; then
    rm -rf "$CONFIG_DIR"
    if getent passwd linuxlens >/dev/null 2>&1 && command -v userdel >/dev/null 2>&1; then
      userdel linuxlens 2>/dev/null || true
    fi
    say "Removed LinuxLens, its service, its settings and the linuxlens user."
  else
    say "Removed LinuxLens and its service. Settings kept in $CONFIG_DIR (use --purge to remove)."
  fi
  if command -v ufw >/dev/null 2>&1 && grep -qE "^${DEFAULT_PORT}(/tcp)? " <<<"$(ufw status 2>/dev/null)"; then
    say "Firewall rules for port ${DEFAULT_PORT} still exist. Review them with: sudo ufw status numbered"
  fi
  exit 0
fi

# ---------------------------------------------------------------- helpers
SCRIPT_PATH="${BASH_SOURCE[0]:-}"
SOURCE_DIR=""
if [[ -n "$SCRIPT_PATH" && -f "$SCRIPT_PATH" ]]; then
  SOURCE_DIR="$(cd -- "$(dirname -- "$SCRIPT_PATH")" && pwd)"
fi
HAS_SOURCE=false
if [[ -n "$SOURCE_DIR" && -f "$SOURCE_DIR/go.mod" && -d "$SOURCE_DIR/cmd/linuxlens" ]]; then
  HAS_SOURCE=true
fi

if [[ -z "$REPO" ]]; then
  REMOTE_URL="$( [[ -n "$SOURCE_DIR" ]] && git -C "$SOURCE_DIR" remote get-url origin 2>/dev/null || true)"
  case "$REMOTE_URL" in
    https://github.com/*) REPO="${REMOTE_URL#https://github.com/}" ;;
    git@github.com:*) REPO="${REMOTE_URL#git@github.com:}" ;;
    ssh://git@github.com/*) REPO="${REMOTE_URL#ssh://git@github.com/}" ;;
    *) REPO="$DEFAULT_REPO" ;;
  esac
  REPO="${REPO%.git}"
fi
[[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || fail "Repository must be written as OWNER/REPOSITORY."
[[ "$VERSION" == "latest" || "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?$ ]] || fail "--version must look like v1.2.3"

case "$(uname -m)" in
  x86_64|amd64) ARCH="amd64"; GO_ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64"; GO_ARCH="arm64" ;;
  armv7l|armv7*|armv8l) ARCH="armv7"; GO_ARCH="armv6l" ;;
  armv6l) ARCH="armv6"; GO_ARCH="armv6l" ;;
  i386|i486|i586|i686) ARCH="386"; GO_ARCH="386" ;;
  ppc64le) ARCH="ppc64le"; GO_ARCH="ppc64le" ;;
  s390x) ARCH="s390x"; GO_ARCH="s390x" ;;
  riscv64) ARCH="riscv64"; GO_ARCH="riscv64" ;;
  *) fail "Unsupported CPU architecture: $(uname -m)." ;;
esac
ASSET="linuxlens-linux-${ARCH}"

fetch() { # fetch URL OUTPUT
  if command -v curl >/dev/null 2>&1; then
    curl --fail --location --silent --show-error --retry 2 --proto '=https' --tlsv1.2 "$1" --output "$2"
  elif command -v wget >/dev/null 2>&1; then
    wget --quiet --https-only --output-document="$2" "$1"
  else
    fail "curl or wget is required to download LinuxLens. Install one with your package manager."
  fi
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  else fail "sha256sum is required to verify downloads."
  fi
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

download_release() {
  local base
  if [[ "$VERSION" == "latest" ]]; then
    base="https://github.com/${REPO}/releases/latest/download"
  else
    base="https://github.com/${REPO}/releases/download/${VERSION}"
  fi
  say "Downloading ${ASSET} (${VERSION}) from github.com/${REPO}..."
  fetch "$base/$ASSET" "$TMP_DIR/linuxlens" || return 1
  fetch "$base/checksums.txt" "$TMP_DIR/checksums.txt" || { warn "The release has no checksums.txt; refusing to install an unverified binary."; return 1; }
  if command -v cosign >/dev/null 2>&1; then
    fetch "$base/checksums.txt.sig" "$TMP_DIR/checksums.txt.sig" || fail "Could not download the checksum signature."
    fetch "$base/checksums.txt.pem" "$TMP_DIR/checksums.txt.pem" || fail "Could not download the checksum signing certificate."
    cosign verify-blob "$TMP_DIR/checksums.txt" \
      --signature "$TMP_DIR/checksums.txt.sig" \
      --certificate "$TMP_DIR/checksums.txt.pem" \
      --certificate-identity-regexp "^https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/v.*$" \
      --certificate-oidc-issuer "https://token.actions.githubusercontent.com" >/dev/null \
      || fail "Signature verification failed for checksums.txt. Nothing was installed."
    say "Release signature verified."
  else
    warn "cosign is not installed; checksums.txt signature was not verified (SHA-256 binary check still applies)."
  fi
  local expected actual
  expected="$(awk -v f="$ASSET" '$2 == f || $2 == "*"f {print $1}' "$TMP_DIR/checksums.txt")"
  actual="$(sha256_of "$TMP_DIR/linuxlens")"
  [[ -n "$expected" ]] || { warn "checksums.txt does not list $ASSET."; return 1; }
  [[ "$expected" == "$actual" ]] || fail "Checksum mismatch for $ASSET (expected $expected, got $actual). Nothing was installed."
  say "Checksum verified."
}

version_ge() { # version_ge 1.27.5 1.22
  local IFS=.
  local -a a b
  read -r -a a <<<"$1"
  read -r -a b <<<"$2"
  for i in 0 1 2; do
    local x="${a[i]:-0}" y="${b[i]:-0}"
    x="${x%%[!0-9]*}"; y="${y%%[!0-9]*}"; x="${x:-0}"; y="${y:-0}"
    (( 10#$x > 10#$y )) && return 0
    (( 10#$x < 10#$y )) && return 1
  done
  return 0
}

build_from_source() {
  [[ "$HAS_SOURCE" == true ]] || fail "--from-source needs to run from a LinuxLens source checkout."
  local need go_bin go_version
  need="$(awk '$1 == "go" {print $2; exit}' "$SOURCE_DIR/go.mod")"
  go_bin="$(command -v go || true)"
  go_version=""
  [[ -n "$go_bin" ]] && go_version="$("$go_bin" env GOVERSION 2>/dev/null | sed 's/^go//')"
  if [[ -z "$go_version" ]] || ! version_ge "$go_version" "$need"; then
    local tarball="go${GO_FALLBACK_VERSION}.linux-${GO_ARCH}.tar.gz"
    say "Go ${go_version:-not installed} is older than ${need}; downloading a temporary Go ${GO_FALLBACK_VERSION} (removed afterwards)..."
    fetch "https://go.dev/dl/${tarball}" "$TMP_DIR/$tarball" || fail "Could not download Go from go.dev."
    fetch "https://go.dev/dl/${tarball}.sha256" "$TMP_DIR/$tarball.sha256" || fail "Could not download the Go checksum from go.dev."
    [[ "$(sha256_of "$TMP_DIR/$tarball")" == "$(tr -d '[:space:]' <"$TMP_DIR/$tarball.sha256")" ]] || fail "Go download checksum mismatch."
    tar -xzf "$TMP_DIR/$tarball" -C "$TMP_DIR"
    go_bin="$TMP_DIR/go/bin/go"
    go_version="$GO_FALLBACK_VERSION"
  fi
  local build_version
  build_version="$(git -C "$SOURCE_DIR" describe --tags --always --dirty 2>/dev/null || echo source)"
  say "Building LinuxLens ${build_version} with Go ${go_version}..."
  (cd "$SOURCE_DIR" && CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=mod GOCACHE="$TMP_DIR/gocache" GOPATH="$TMP_DIR/gopath" \
    "$go_bin" build -trimpath -ldflags="-s -w -X main.version=${build_version}" -o "$TMP_DIR/linuxlens" ./cmd/linuxlens) \
    || fail "Could not build LinuxLens from source."
}

# ---------------------------------------------------------------- get binary
if [[ "$FROM_SOURCE" == true ]]; then
  build_from_source
elif ! download_release; then
  if [[ "$HAS_SOURCE" == true ]]; then
    warn "No usable release download; building from this source checkout instead."
    build_from_source
  else
    fail "Could not download a LinuxLens release for ${ARCH}. Check https://github.com/${REPO}/releases, or run this installer from a source checkout with --from-source."
  fi
fi
chmod 0755 "$TMP_DIR/linuxlens"
"$TMP_DIR/linuxlens" -version >/dev/null 2>&1 || fail "The downloaded binary does not run on this machine (${ARCH})."
NEW_VERSION="$("$TMP_DIR/linuxlens" -version | awk '{print $2}')"

# ---------------------------------------------------------------- settings
get_env() { [[ -f "$ENV_PATH" ]] && awk -F= -v k="$1" '$1 == k {sub(/^[^=]*=/, ""); v=$0} END {print v}' "$ENV_PATH" || true; }
set_env() { # set_env KEY VALUE (empty VALUE removes the key)
  local tmp="$TMP_DIR/env"
  [[ -f "$ENV_PATH" ]] && grep -v -E "^#?$1=" "$ENV_PATH" >"$tmp" || : >"$tmp"
  [[ -n "$2" ]] && printf '%s=%s\n' "$1" "$2" >>"$tmp"
  install -o root -g root -m 0640 "$tmp" "$ENV_PATH"
}

install -d -o root -g root -m 0755 "$CONFIG_DIR"
if [[ ! -f "$ENV_PATH" ]]; then
  printf '# LinuxLens settings, kept across upgrades. After editing: sudo systemctl restart linuxlens\n# All options: https://github.com/%s#settings\n' "$REPO" >"$TMP_DIR/env.new"
  install -o root -g root -m 0640 "$TMP_DIR/env.new" "$ENV_PATH"
fi
# Older versions used a dashboard token; it is no longer used.
if grep -q '^LINUXLENS_TOKEN=' "$ENV_PATH"; then
  set_env LINUXLENS_TOKEN ""
fi
if [[ -f "$LEGACY_DROPIN" ]] && grep -qE 'LINUXLENS_TOKEN|/etc/linuxlens/linuxlens\.env' "$LEGACY_DROPIN"; then
  rm -f "$LEGACY_DROPIN"
  rmdir "$(dirname "$LEGACY_DROPIN")" 2>/dev/null || true
fi

CURRENT_LISTEN="$(get_env LINUXLENS_LISTEN)"
FIRST_INSTALL=false
[[ -z "$CURRENT_LISTEN" ]] && FIRST_INSTALL=true

# New installations start behind the login page with a usable initial account.
# Upgrades preserve whatever authentication settings the administrator chose.
if [[ "$FIRST_INSTALL" == true ]] && [[ -z "$(get_env LINUXLENS_AUTH_USER)" ]] && [[ -z "$(get_env LINUXLENS_AUTH_PASSWORD_HASH)" ]]; then
  set_env LINUXLENS_AUTH_USER "admin"
  set_env LINUXLENS_AUTH_PASSWORD_HASH '$2y$12$mMiFyofk9uFC9.4A1LkULO7ML2JL/08rdHPLtccgIjjNReloTAbau'
  say "Enabled dashboard sign-in for the new install (username: admin, initial password: admin123). Change it after first login."
fi

tailscale_ip() {
  { command -v tailscale >/dev/null 2>&1 && tailscale ip -4 2>/dev/null | head -n1; } ||
    { ip -4 -o addr show dev tailscale0 2>/dev/null | awk '{sub(/\/.*/, "", $4); print $4; exit}'; } || true
}
admin_ip() { # the address this SSH session comes from, as a suggestion
  local who_ip
  who_ip="$(who am i 2>/dev/null | sed -n 's/.*(\([0-9a-fA-F.:]*\)).*/\1/p')"
  if [[ -n "$who_ip" ]]; then
    echo "$who_ip"
  else
    echo "${SSH_CLIENT:-}" | awk '{print $1}'
  fi
}

INTERACTIVE=false
if [[ "$ASSUME_YES" != true ]] && [[ -r /dev/tty ]] && { : </dev/tty; } 2>/dev/null; then
  INTERACTIVE=true
fi

if [[ -z "$LISTEN" && "$FIRST_INSTALL" == true && "$ALLOW_SET" == false && "$INTERACTIVE" == true ]]; then
  TS_IP="$(tailscale_ip)"
  MY_IP="$(admin_ip)"
  {
    echo
    echo "LinuxLens has no sign-in page and shows usernames, IP addresses, open ports and"
    echo "software versions. Choose who can open it (you can change this later in $ENV_PATH):"
    echo "  1) Only through an SSH tunnel (most private; listens on 127.0.0.1)"
    if [[ -n "$TS_IP" ]]; then echo "  2) Only over Tailscale (listens on $TS_IP)"; else echo "  2) Only over Tailscale (Tailscale not detected)"; fi
    echo "  3) Only from IP addresses I list${MY_IP:+ (suggested: $MY_IP)}"
    echo "  4) Anyone who can reach port ${DEFAULT_PORT} (I restrict it in my cloud firewall)"
  } >/dev/tty
  read -r -p "Choice [3]: " CHOICE </dev/tty || CHOICE=""
  case "${CHOICE:-3}" in
    1) LISTEN="127.0.0.1:${DEFAULT_PORT}" ;;
    2) [[ -n "$TS_IP" ]] || fail "Tailscale was not detected. Install and connect Tailscale first, or choose another option."
       LISTEN="${TS_IP}:${DEFAULT_PORT}" ;;
    3) read -r -p "Allowed IPs or ranges, comma separated [${MY_IP}]: " ALLOW </dev/tty || ALLOW=""
       ALLOW="${ALLOW:-$MY_IP}"
       [[ -n "$ALLOW" ]] || fail "No IP address given."
       ALLOW_SET=true
       LISTEN="0.0.0.0:${DEFAULT_PORT}" ;;
    4)
       echo "WARNING: LinuxLens will listen on every network interface. Restrict TCP ${DEFAULT_PORT} in your firewall before continuing."
       INSECURE_PUBLIC=true
       LISTEN="0.0.0.0:${DEFAULT_PORT}" ;;
    *) fail "Unknown choice: $CHOICE" ;;
  esac
fi
if [[ -z "$LISTEN" && "$FIRST_INSTALL" == true && "$ALLOW_SET" == true ]]; then
  LISTEN="0.0.0.0:${DEFAULT_PORT}"
elif [[ -z "$LISTEN" && "$FIRST_INSTALL" == true ]]; then
  LISTEN="127.0.0.1:${DEFAULT_PORT}"
  say "Non-interactive install: dashboard is local-only at http://${LISTEN}. Reach it with: ssh -L ${DEFAULT_PORT}:127.0.0.1:${DEFAULT_PORT} <user>@<server>"
fi
[[ -n "$LISTEN" ]] && set_env LINUXLENS_LISTEN "$LISTEN"
[[ "$ALLOW_SET" == true ]] && set_env LINUXLENS_ALLOW "$ALLOW"
[[ "$ALLOWED_HOSTS_SET" == true ]] && set_env LINUXLENS_ALLOWED_HOSTS "$ALLOWED_HOSTS"
if [[ "$INSECURE_PUBLIC" == true ]]; then
  warn "Explicit unsafe public access is enabled without an IP allow list or sign-in."
  set_env LINUXLENS_INSECURE_PUBLIC true
fi
LISTEN="$(get_env LINUXLENS_LISTEN)"
ALLOW="$(get_env LINUXLENS_ALLOW)"
PORT="${LISTEN##*:}"
LISTEN_HOST="${LISTEN%:*}"
LISTEN_HOST="${LISTEN_HOST#[}"; LISTEN_HOST="${LISTEN_HOST%]}"
# Validate the settings with the new binary before touching the running service.
LINUXLENS_AUTH_USER="$(get_env LINUXLENS_AUTH_USER)" \
LINUXLENS_AUTH_PASSWORD_HASH="$(get_env LINUXLENS_AUTH_PASSWORD_HASH)" \
LINUXLENS_INSECURE_PUBLIC="$(get_env LINUXLENS_INSECURE_PUBLIC)" \
LINUXLENS_API_TOKEN="$(get_env LINUXLENS_API_TOKEN)" \
LINUXLENS_SESSION_TTL="$(get_env LINUXLENS_SESSION_TTL)" \
LINUXLENS_TLS_CERT="$(get_env LINUXLENS_TLS_CERT)" \
LINUXLENS_TLS_KEY="$(get_env LINUXLENS_TLS_KEY)" \
LINUXLENS_TRUSTED_PROXIES="$(get_env LINUXLENS_TRUSTED_PROXIES)" \
LINUXLENS_ALLOW_LOOPBACK="$(get_env LINUXLENS_ALLOW_LOOPBACK)" \
LINUXLENS_VISITOR_LOG="$(get_env LINUXLENS_VISITOR_LOG)" \
LINUXLENS_REQUEST_RATE="$(get_env LINUXLENS_REQUEST_RATE)" \
LINUXLENS_REQUEST_BURST="$(get_env LINUXLENS_REQUEST_BURST)" \
LINUXLENS_MAX_CONCURRENT="$(get_env LINUXLENS_MAX_CONCURRENT)" \
  "$TMP_DIR/linuxlens" -listen "$LISTEN" -allow "$ALLOW" -check >/dev/null || fail "Invalid settings in $ENV_PATH."

# ---------------------------------------------------------------- install
install -o root -g root -m 0755 "$TMP_DIR/linuxlens" "$INSTALL_PATH.new"
mv -f "$INSTALL_PATH.new" "$INSTALL_PATH"

# A fixed unprivileged system user (no shell, no home, locked password).
if ! getent passwd linuxlens >/dev/null 2>&1; then
  NOLOGIN="$(command -v nologin || echo /bin/false)"
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell "$NOLOGIN" --comment "LinuxLens read-only monitor" linuxlens
  elif command -v adduser >/dev/null 2>&1; then
    adduser -S -D -H -h /nonexistent -s "$NOLOGIN" linuxlens 2>/dev/null || adduser --system --group --no-create-home --home /nonexistent --shell "$NOLOGIN" linuxlens
  else
    fail "Could not create the 'linuxlens' system user: useradd is missing."
  fi
  say "Created the unprivileged system user 'linuxlens'."
fi
chown root:linuxlens "$ENV_PATH"
chmod 0640 "$ENV_PATH"
printf '%s  %s\n' "$(sha256_of "$TMP_DIR/linuxlens")" "$ASSET" >"$TMP_DIR/installed.sha256"
install -o root -g linuxlens -m 0640 "$TMP_DIR/installed.sha256" "$CONFIG_DIR/installed.sha256"

# Write the unit embedded in the binary, keeping only groups that exist here.
GROUPS_FOUND=()
for g in systemd-journal adm audio; do
  getent group "$g" >/dev/null 2>&1 && GROUPS_FOUND+=("$g")
done
"$INSTALL_PATH" -print-unit >"$TMP_DIR/unit"
if [[ ${#GROUPS_FOUND[@]} -gt 0 ]]; then
  sed -i "s/^SupplementaryGroups=.*/SupplementaryGroups=${GROUPS_FOUND[*]}/" "$TMP_DIR/unit"
else
  sed -i '/^SupplementaryGroups=/d' "$TMP_DIR/unit"
fi
install -o root -g root -m 0644 "$TMP_DIR/unit" "$SERVICE_PATH"
if command -v systemd-analyze >/dev/null 2>&1; then
  systemd-analyze verify "$SERVICE_PATH" 2>&1 | grep -v -E 'Unknown key|Unknown lvalue' | sed 's/^/LinuxLens: systemd: /' >&2 || true
fi

systemctl daemon-reload
systemctl enable linuxlens.service >/dev/null 2>&1
systemctl restart linuxlens.service

# ---------------------------------------------------------------- firewall
firewall_note() {
  if command -v ufw >/dev/null 2>&1 && grep -q '^Status: active' <<<"$(ufw status 2>/dev/null)"; then
    if grep -qE "^${PORT}(/tcp)? +ALLOW +Anywhere" <<<"$(ufw status 2>/dev/null)"; then
      warn "UFW allows port ${PORT} from ANYWHERE (an older LinuxLens installer added this)."
      warn "Remove it with: sudo ufw delete allow ${PORT}/tcp"
    fi
    echo "ufw"
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    echo "firewalld"
  fi
}
FW="$(firewall_note)"
EXPOSED=false
[[ "$LISTEN_HOST" == "0.0.0.0" || "$LISTEN_HOST" == "::" || -z "$LISTEN_HOST" ]] && EXPOSED=true
if [[ "$OPEN_FIREWALL" == true ]]; then
  [[ -n "$ALLOW" ]] || fail "--open-firewall needs --allow so the port is only opened to specific addresses."
  IFS=', ' read -r -a CIDRS <<<"$ALLOW"
  for cidr in "${CIDRS[@]}"; do
    [[ -z "$cidr" ]] && continue
    case "$FW" in
      ufw) ufw allow from "$cidr" to any port "$PORT" proto tcp comment 'LinuxLens' >/dev/null && say "UFW: allowed $cidr to port $PORT." ;;
      firewalld)
        family=ipv4; [[ "$cidr" == *:* ]] && family=ipv6
        firewall-cmd --permanent --add-rich-rule="rule family=$family source address=$cidr port port=$PORT protocol=tcp accept" >/dev/null && say "firewalld: allowed $cidr to port $PORT." ;;
      *) warn "No active UFW or firewalld found; allow $cidr to TCP $PORT in your cloud firewall." ;;
    esac
  done
  [[ "$FW" == "firewalld" ]] && firewall-cmd --reload >/dev/null
fi

# ---------------------------------------------------------------- check
CHECK_HOST="127.0.0.1"
if [[ "$EXPOSED" != true && "$LISTEN_HOST" != "127.0.0.1" && "$LISTEN_HOST" != "localhost" ]]; then
  CHECK_HOST="$LISTEN_HOST"
fi
[[ "$CHECK_HOST" == *:* ]] && CHECK_HOST="[$CHECK_HOST]"
local_get() { # plain-HTTP request to the local service
  if command -v curl >/dev/null 2>&1; then curl --fail --silent --max-time 3 "$1" --output "$2" 2>/dev/null
  else wget --quiet --timeout=3 --output-document="$2" "$1" 2>/dev/null
  fi
}
HEALTH=""
for _ in $(seq 1 30); do
  if local_get "http://${CHECK_HOST}:${PORT}/api/health?format=text" "$TMP_DIR/health"; then
    HEALTH="$(cat "$TMP_DIR/health")"
    break
  fi
  sleep 1
done

echo
if [[ -z "$HEALTH" ]]; then
  warn "LinuxLens did not answer on ${CHECK_HOST}:${PORT}. Check: sudo journalctl -u linuxlens -n 50 --no-pager"
else
  say "Installed ${NEW_VERSION} and running. What it can read on this server:"
  printf '%s\n' "$HEALTH" | tail -n +2 | sed 's/^/    /'
fi
echo
case "$LISTEN_HOST" in
  127.0.0.1|localhost|::1)
    say "Listening on this machine only. From your computer run:"
    say "    ssh -L ${PORT}:127.0.0.1:${PORT} YOUR_USER@THIS_SERVER"
    say "then open http://localhost:${PORT}" ;;
  0.0.0.0|::|"")
    say "Open http://SERVER_IP:${PORT} in your browser."
    if [[ -n "$ALLOW" ]]; then
      say "Only these clients are allowed by LinuxLens: ${ALLOW} (plus this machine)."
    else
      warn "Any client that can reach port ${PORT} can view the dashboard."
      warn "Limit it with: sudo bash install.sh --allow YOUR_IP   (and in your cloud firewall)"
    fi
    if [[ "$OPEN_FIREWALL" != true ]]; then
      case "$FW" in
        ufw) say "UFW is active and was not changed. To allow only your IP: sudo ufw allow from YOUR_IP to any port ${PORT} proto tcp" ;;
        firewalld) say "firewalld is active and was not changed. To allow only your IP: sudo firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=YOUR_IP port port=${PORT} protocol=tcp accept' && sudo firewall-cmd --reload" ;;
      esac
      say "Cloud providers also have a network firewall: allow TCP ${PORT} only from your own IP there."
    fi ;;
  *)
    say "Open http://${LISTEN_HOST}:${PORT} (reachable only on that address)." ;;
esac
say "Settings: ${ENV_PATH}   Status: sudo systemctl status linuxlens --no-pager"
