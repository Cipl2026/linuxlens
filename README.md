# LinuxLens

A lightweight, **read-only** dashboard for one Linux server: CPU, memory, disks, who is signed in, SSH sign-in history, open ports and connections, website requests, failed services and the programs using the most memory. Every number comes with a plain-language explanation and its data source.

LinuxLens never restarts services, changes firewall rules or edits server settings. It runs as a sandboxed systemd service with no special privileges.

## Install

Run on the Linux server you want to monitor. A published release installs a prebuilt binary and verifies its SHA-256 checksum; Go is not needed for that route.

### Install the latest published release

```sh
curl -fsSL https://github.com/Cipl2026/linuxlens/releases/latest/download/install.sh -o install.sh
less install.sh          # optional: read it first
sudo bash install.sh
```

If the `curl` command returns **404**, no GitHub release has been published yet. Use the source-checkout steps below instead.

On a first install it asks who should be able to open the dashboard (see [Access and security](#access-and-security)). For scripts, pass the answer instead:

```sh
sudo bash install.sh --yes --allow 203.0.113.5            # all interfaces, only your IP allowed
sudo bash install.sh --yes --listen 127.0.0.1:9070        # SSH tunnel only
sudo bash install.sh --yes --listen 100.101.102.103:9070  # Tailscale address only
```

Supported: any systemd-based distribution (Ubuntu, Debian, RHEL, Rocky, Alma, Fedora, Amazon Linux, Arch, openSUSE...) on `amd64`, `arm64`, `armv7`, `armv6` (Raspberry Pi), `386`, `ppc64le`, `s390x` and `riscv64`.

At the end, the installer prints which data sources LinuxLens can read on your server, for example:

```text
ssh          ok          systemd journal
web          unavailable access logs | No Nginx or Apache access log was found ...
```

### Upgrade to the latest release

Run this on the server from its LinuxLens checkout:

```sh
cd ~/linuxlens-source
git pull --ff-only
sudo ./install.sh
```

The installer downloads and verifies the latest published release, then restarts the service. If no release has been published yet, it builds from the updated checkout. Existing settings are kept; there is no separate restart command.

### Pin a version or uninstall

```sh
sudo bash install.sh --version v1.2.0    # install a specific release
sudo bash install.sh --uninstall         # remove service and binary (keeps /etc/linuxlens)
sudo bash install.sh --uninstall --purge # also remove settings
```

### Install from source (use this if the release URL returns 404)

```sh
sudo apt update
sudo apt install -y git curl ca-certificates
git clone https://github.com/Cipl2026/linuxlens.git linuxlens-source
cd linuxlens-source
sudo bash ./install.sh --from-source
```

These package commands are for Ubuntu/Debian. On other systemd-based distributions, install `git`, `curl`, and CA certificates with that distribution's package manager, then run the `git clone` and installer commands. The installer downloads a temporary Go toolchain if the server's Go is missing or older than the version in `go.mod`, verifies its SHA-256, and removes it after the build.

During first-time setup, choose **1** for an SSH tunnel, or **3** and enter the office computer's IP address for direct access from that IP. The server's own IP is not the client IP.

## Access and security

Anyone who can load LinuxLens can see usernames, source IPs, SSH key fingerprints, open ports, process names and software versions. Use a private tunnel/network, an IP allow list, or the optional built-in sign-in:

| Option | Setting | Notes |
|---|---|---|
| **SSH tunnel (most private)** | `LINUXLENS_LISTEN=127.0.0.1:9070` | Nothing is exposed. From your computer: `ssh -L 9070:127.0.0.1:9070 you@server`, then open `http://localhost:9070`. |
| **Private network** (Tailscale, WireGuard, VPC) | `LINUXLENS_LISTEN=100.x.y.z:9070` | Only reachable on that address. |
| **Public IP, your addresses only** | `LINUXLENS_LISTEN=0.0.0.0:9070` and `LINUXLENS_ALLOW=203.0.113.5` | LinuxLens refuses every other client. Also restrict TCP 9070 in your cloud firewall. |
| **Sign-in** | `LINUXLENS_AUTH_USER` and `LINUXLENS_AUTH_PASSWORD_HASH` | Protects page and API routes with an in-memory session. Generate a bcrypt hash using `linuxlens -hash-password`; never put a plaintext password in the env file. |

Built-in protections:

- **IP allowlist** (`LINUXLENS_ALLOW`): requests from other addresses get `403`. Loopback is allowed by default so SSH tunnels work; `LINUXLENS_ALLOW_LOOPBACK=false` disables that exemption. A trusted reverse proxy can be configured with `LINUXLENS_TRUSTED_PROXIES`; forwarded headers from any other peer are ignored.
- **Host-name check**: requests must use an IP address, `localhost`, the server's hostname or a name in `LINUXLENS_ALLOWED_HOSTS`. This blocks DNS-rebinding attacks, where a website you visit tries to read a dashboard on your private network.
- **No firewall changes by default.** The installer prints the exact UFW or firewalld command instead. `--open-firewall` adds rules **only** for the `--allow` addresses, never for "anywhere". Older installers ran `ufw allow 9070/tcp`; the installer warns if that rule still exists (`sudo ufw delete allow 9070/tcp` removes it).
- **Forced refresh is rate-limited** (one full re-read per 15 seconds), so visitors cannot make the server re-scan logs continuously.
- A non-loopback listener with no allow list or built-in sign-in is refused by default. `LINUXLENS_INSECURE_PUBLIC=true` explicitly opts into that unsafe configuration. The installer uses a loopback-only default for a non-interactive new install and prints the SSH tunnel command.
- Built-in TLS is enabled when both `LINUXLENS_TLS_CERT` and `LINUXLENS_TLS_KEY` are set. The `linuxlens` user must be able to read both files. A narrow systemd drop-in can provide root-readable certbot files as service credentials:

  ```ini
  [Service]
  LoadCredential=linuxlens.crt:/etc/letsencrypt/live/monitor/fullchain.pem
  LoadCredential=linuxlens.key:/etc/letsencrypt/live/monitor/privkey.pem
  Environment=LINUXLENS_TLS_CERT=%d/linuxlens.crt
  Environment=LINUXLENS_TLS_KEY=%d/linuxlens.key
  ```

  Or use `ReadOnlyPaths=/etc/letsencrypt/live/monitor /etc/letsencrypt/archive/monitor` and grant the service user read access. LinuxLens reloads certificate files on new TLS handshakes, including after certbot replaces them.
- Sessions are memory-only and expire after 12 hours idle by default. `LINUXLENS_API_TOKEN` is an optional bearer credential for API scripts. `LINUXLENS_VISITOR_LOG=false` disables the in-memory page-visit list. `LINUXLENS_REQUEST_RATE`, `LINUXLENS_REQUEST_BURST` and `LINUXLENS_MAX_CONCURRENT` set request caps.
- Optional extra layer, enforced by systemd: `sudo systemctl edit linuxlens` and add `IPAddressDeny=any` plus `IPAddressAllow=localhost 203.0.113.5`. This also blocks the outbound internet checks unless you allow their targets or set `LINUXLENS_PROBES=false`, and the cloud location lookup unless you add `169.254.169.254` (Alibaba Cloud: `100.100.100.200`) to `IPAddressAllow`. If you enable IP geolocation, allow ipinfo.io's addresses too or leave it off.

## Settings

Settings live in `/etc/linuxlens/linuxlens.env` and survive upgrades. After editing, run `sudo systemctl restart linuxlens`. See [`deploy/linuxlens.env.example`](deploy/linuxlens.env.example).

| Variable | Default | Meaning |
|---|---|---|
| `LINUXLENS_LISTEN` | `127.0.0.1:9070` | Address and port to listen on. |
| `LINUXLENS_ALLOW` | empty (any client) | Comma-separated client IPs/CIDRs allowed. |
| `LINUXLENS_ALLOWED_HOSTS` | empty | Extra host names for the address bar, e.g. `monitor.example.com`, `*.tailnet.ts.net`. |
| `LINUXLENS_AUTH_USER` / `LINUXLENS_AUTH_PASSWORD_HASH` | empty | Optional sign-in username and bcrypt hash. Set both; make the hash with `linuxlens -hash-password`. |
| `LINUXLENS_SESSION_TTL` | `12h` | Idle session lifetime. |
| `LINUXLENS_API_TOKEN` | empty | Optional bearer token for API clients. |
| `LINUXLENS_INSECURE_PUBLIC` | `false` | Explicitly permit a remote listener with no sign-in or IP allow list. Unsafe. |
| `LINUXLENS_TRUSTED_PROXIES` | empty | Proxy addresses/CIDRs allowed to supply X-Forwarded-For / X-Real-IP. |
| `LINUXLENS_ALLOW_LOOPBACK` | `true` | Keep local requests exempt from a configured IP allow list. |
| `LINUXLENS_VISITOR_LOG` | `false` | Store a bounded list of page visits in memory. |
| `LINUXLENS_REQUEST_RATE` / `LINUXLENS_REQUEST_BURST` | `20` / `40` | Per-IP token-bucket limit. |
| `LINUXLENS_MAX_CONCURRENT` | `256` | Maximum concurrent HTTP requests. |
| `LINUXLENS_TLS_CERT` / `LINUXLENS_TLS_KEY` | empty | Enable direct HTTPS when both PEM paths are set. |
| `LINUXLENS_WEB_LOGS` | standard Nginx/Apache paths | Comma-separated access-log globs. |
| `LINUXLENS_PROBES` | `true` | DNS and internet checks, once a minute. |
| `LINUXLENS_DNS_PROBE` / `LINUXLENS_TCP_PROBE` | `example.com` / `1.1.1.1:443` | Targets of those checks. |
| `LINUXLENS_CLOUD_METADATA` | `true` | Ask the cloud provider's fixed metadata address (`169.254.169.254`, or `100.100.100.200` on Alibaba Cloud) for region and zone, every 6 hours. Only used when the hardware identifies a known provider. |
| `LINUXLENS_LOCATION` | empty | Your own description of where the server is. Used before any other location source. |
| `LINUXLENS_GEOCLUE` | `true` | Ask GeoClue2 for an estimate, only if it is already running and configured to allow LinuxLens (see Server location). |
| `LINUXLENS_IP_GEOLOCATION` | `off` | `ipinfo` sends the server's public IP to ipinfo.io once a day for a city-level estimate. |
| `LINUXLENS_LOCATION_PRECISION` | `coarse` | Coordinates shown: `hidden`, `coarse` (about 11 km) or `accuracy` (as reported, at most about 110 m). |
| `LINUXLENS_PACKAGE_UPDATES` | `true` | Count pending OS updates with a read-only simulation, every 6 hours. Last-refresh and last-install times are still shown when this is off. |

The same options exist as flags (`linuxlens -help`).

## What each page shows, and where it comes from

| Page | Readings | Source | Needs |
|---|---|---|---|
| Overview, RAM & storage | CPU, load, memory, swap, disks (space and inodes), 1-hour history | `/proc`, `statfs` | Nothing special |
| Users & logins: live | Who is signed in now and which programs run in their terminals | `who -u`, falling back to `loginctl` | Readable `/run/utmp` or systemd-logind |
| Users & logins: history | SSH sign-ins over 24 hours: **successful**, **failed** (wrong password or key) and **rejected** (unknown users, scanners, connections closed before authentication) | `sshd` journal, Tailscale SSH audit journal, falling back to `/var/log/auth.log` or `/var/log/secure` | `systemd-journal` group (set in the service) |
| IPs & internet | Listening ports, current TCP connections (inbound/outbound), traffic rate, link state, speed, packet, error and drop counters per interface, DNS and internet checks | `/proc/net`, `/sys/class/net` | Nothing special |
| IPs & internet: website | Requests, 4xx/5xx, bots and scripts, top client IPs and paths (query strings removed) | Nginx/Apache access logs, read incrementally | Readable logs (see below) |
| Hardware & health | CPU temperature and other sensors, server location (administrator setting, cloud region, GeoClue estimate or opt-in IP estimate), processor model and frequency, load explained against the CPU count, OS update counts, last boot and uptime | `/sys/class/hwmon`, `/sys/class/thermal`, `/sys/class/dmi/id`, cloud metadata, GeoClue2 (D-Bus), `/proc/cpuinfo`, `/proc/stat`, apt/dnf | Nothing special (see below) |
| Apps & services | Failed systemd units with a priority; programs grouped by name with total memory | `systemctl --failed` (falls back to the systemd journal), `/proc` | systemd |

Each section shows its source and when it was read. When something is unavailable, the page says why and what to check, and **Overview → Reading notes** lists the status of every source.

## Security checks

The Security page is a quick checklist, not a full audit. It refreshes about every 10 minutes. LinuxLens runs as its unprivileged service user; it never reads `/etc/shadow`, changes settings or asks for root. A source that cannot be read is marked unavailable or partial with a hint.

| Check | Data source | Permission needed |
|---|---|---|
| SSH server options and `Match` block note | `/etc/ssh/sshd_config` and `Include` files | Read access to SSH config files; no root |
| SSH failures/rejections by hour, IP and username; failed-then-successful IPs | `sshd` and Tailscale SSH systemd journals or `/var/log/auth.log` / `/var/log/secure`; `/etc/passwd` | Existing `systemd-journal` / `adm` service groups; standard passwd readability |
| Host firewall and fail2ban state | `/etc/ufw/ufw.conf`, `systemctl is-active`, fail2ban journal | Read UFW config and systemd D-Bus/journal; no root |
| Exposed databases, caches, Docker APIs and admin panels | Existing listening TCP sockets from `/proc/net` | Standard `/proc` access |
| UID 0 accounts, system accounts with login shells, privileged group members, new accounts | `/etc/passwd`, `/etc/group`, `/var/lib/linuxlens/security-accounts.json` | Read account files and the systemd-managed `StateDirectory=linuxlens` for LinuxLens' small account snapshot |
| sudo/su totals and failed privilege attempts | systemd journal (`_COMM=sudo`, `_COMM=su`) | `systemd-journal` group; command lines are not shown |
| Security updates, reboot requirement and automatic updater units | Existing package update reading, `/var/run/reboot-required*`, systemd | Package-manager data already available to LinuxLens; standard file/D-Bus reads |
| Kernel hardening and time synchronization | `/proc/sys/*`, `timedatectl`, systemd unit state | Standard `/proc` and systemd D-Bus reads |
| Web scanner, traversal, SQL injection and XSS patterns; 4xx-heavy clients | Nginx/Apache access logs | Read access to configured logs (commonly `adm`); full query strings are discarded |
| LinuxLens binary checksum and settings-file mode | `/proc/self/exe`, `/etc/linuxlens/installed.sha256`, `/etc/linuxlens/linuxlens.env` | Service can read its binary/hash and env file; installer sets env to `root:linuxlens 0640` |

Accounts are compared with a small state file under systemd's `StateDirectory=linuxlens`. If systemd/journal or a config file denies access, LinuxLens reports that check as unavailable; it does not elevate privileges.

Things LinuxLens deliberately does not claim: an IP address does not identify a person or device; a TCP connection is not a website visit; browser and device are guesses from the User-Agent; bot detection is approximate; the commands people typed and files they opened are not recorded.

### Hardware & health readings

The overview only gets a few rows (location, CPU temperature, package updates, up since); details are on **Hardware & health**. Nothing here needs root, extra packages or `lm-sensors`.

- **CPU temperature** comes from the kernel's sensor drivers in `/sys/class/hwmon`, plus `/sys/class/thermal` zones that are not already covered. A reading is called "CPU" only when its driver is known to measure the processor (`coretemp`, `k10temp`, `zenpower`, `cpu_thermal`, `x86_pkg_temp`). Other sensors (NVMe drives, chipset, ACPI zones) are listed with their own names; a generic ACPI zone is never labelled as the CPU. Values outside 0.5–126.5 °C are treated as broken and skipped. Per-core readings are summarised as the hottest core. **High** and **critical** appear only when the sensor reports its own limits (high = at its "max", or within 10 °C of its critical limit); without limits the reading shows "No limit reported" and never a warning. Each value is one sample, so a short spike under load is normal.
- **Why temperature is "Not detected" on cloud VMs**: the physical CPU belongs to the provider, and almost no cloud hypervisor (EC2, GCP, Azure, DigitalOcean, Hetzner Cloud…) passes its sensors to the guest. This is expected and is not a fault.
- **Location**: see [Server location](#server-location) below.
- **Processor** model and counts come from `/proc/cpuinfo`; frequency from `/sys/devices/system/cpu/*/cpufreq` when the kernel exposes it, otherwise the nominal speed in `/proc/cpuinfo` (common on VMs).
- **Load** is shown next to the logical CPU count: a 1-minute load equal to the count means every CPU is busy on average.
- **Package updates** run `apt-get -s upgrade` (a simulation that changes nothing and needs no lock) or `dnf/yum -C check-update` (cached metadata only, no downloads). LinuxLens never refreshes package lists, so counts are only as fresh as the last `apt update`/`dnf makecache`, and that time is shown. On RHEL-family systems the cache is often root-only; the page then explains that counts are unavailable and still shows the last install time.
- **Boot time** is `btime` in `/proc/stat`.

### Server location

LinuxLens tries these sources **in this order** and uses the first that answers. A source that is off, not installed or failing never stops the next one; sources after the answer are not contacted. If none answers, the location is **Unknown** and the page lists every source checked and why each gave nothing. LinuxLens never guesses.

| # | Source | Shown as | Needs | Network |
|---|---|---|---|---|
| 1 | `LINUXLENS_LOCATION` (administrator setting) | "Administrator configured" | Set the variable, e.g. `LINUXLENS_LOCATION="Frankfurt DC, rack 12"` (printable text, up to 100 characters). LinuxLens does not verify it. | None |
| 2 | Cloud provider metadata | "Cloud region" (OpenStack: "Cloud availability zone") | A provider recognised from `/sys/class/dmi/id`: AWS (IMDSv2 token), Google Cloud, Azure, DigitalOcean, Oracle Cloud, Hetzner Cloud, Akamai/Linode (metadata token), Vultr, Alibaba Cloud (hardened-mode token, `100.100.100.200`), OpenStack. On by default (`LINUXLENS_CLOUD_METADATA`). | Only to the fixed link-local metadata address: no proxy, no redirects, 2-second timeout, small plain-text answers only. No request at all on machines that are not a recognised cloud VM. |
| 3 | GeoClue2 over the system D-Bus | "GeoClue estimate ±3 km" | GeoClue already installed, **running**, and configured to allow LinuxLens (below). LinuxLens never starts GeoClue. On by default (`LINUXLENS_GEOCLUE`), so it does nothing until an administrator allows it. | None from LinuxLens. GeoClue's own sources may use an online service (for example Wi-Fi lookups), depending on its configuration. |
| 4 | IP geolocation | "IP-based estimate (approximate)" | **Off by default.** `LINUXLENS_IP_GEOLOCATION=ipinfo` | Sends the server's public IP address to `ipinfo.io` at most once a day. The result is a city/region/country guess for the network, often wrong by a city or more and misleading behind VPNs and some clouds. Coordinates from it are never shown. |

The system **time zone** is shown next to the location as a hint only; it is never used as the location.

**Coordinates.** Only GeoClue gives coordinates. They are rounded on the server before they reach the browser, according to `LINUXLENS_LOCATION_PRECISION`:

- `coarse` (default): at most one decimal place, about 11 km, and fewer when GeoClue reports a worse accuracy.
- `accuracy`: as many decimals as the reported accuracy supports, at most three (about 110 m).
- `hidden`: never show coordinates; the page shows only that an approximate position exists and its accuracy.

GeoClue results are always labelled as estimates with GeoClue's reported accuracy, never as GPS or exact.

**Allowing GeoClue.** GeoClue holds every request until an authorisation "agent" exists for the requesting user. Desktops have one; servers do not. When allowed, LinuxLens registers as the agent **for its own `linuxlens` user only**, and approves only itself. GeoClue accepts that only for IDs on its agent whitelist. As root, create `/etc/geoclue/conf.d/90-linuxlens.conf`, copying your current whitelist from `/etc/geoclue/geoclue.conf` and adding `linuxlens`:

```ini
[agent]
whitelist=geoclue-demo-agent;gnome-shell;io.elementary.desktop.agent-geoclue2;sm.puri.Phosh;lipstick;linuxlens

[linuxlens]
allowed=true
system=true
users=
```

Then `sudo systemctl restart geoclue` (GeoClue before 2.7, for example on Ubuntu 22.04, reads only `/etc/geoclue/geoclue.conf`: make the same changes in that file). Nothing in the LinuxLens service sandbox changes: D-Bus is already reachable through `AF_UNIX`. Without this configuration the page says GeoClue does not allow LinuxLens and shows these steps. Location lookups run at start-up and every 6 hours; a GeoClue lookup gives up after about 20 seconds.

### Service user

The service runs as a fixed system user, `linuxlens` (no shell, no home, no password), created by the installer. Earlier versions used `DynamicUser=yes`, but systems with the classic `dbus-daemon` (for example Ubuntu 22.04) cannot identify dynamic users and drop their D-Bus connections, so `systemctl --failed` failed with "Transport endpoint is not connected" and failed services showed as unavailable. No capability or privilege was added; every other sandbox setting is unchanged. If `systemctl` still cannot be reached, LinuxLens falls back to the journal (units that failed in the last 24 hours) and shows a hint. `install.sh --uninstall --purge` removes the user.

### Distribution notes

- **Debian/Ubuntu**: everything works out of the box. Logs in `/var/log` are readable through the `adm` group, which the service gets.
- **RHEL, Rocky, Alma, Fedora, Amazon Linux**: SSH history comes from the journal. `/var/log/secure` and `/var/log/httpd` are root-only, and `/var/log/nginx` cannot be listed by other users. To let LinuxLens read web logs without giving it root:

  ```sh
  sudo groupadd --system linuxlens-logs
  sudo setfacl -R -m g:linuxlens-logs:rX -m d:g:linuxlens-logs:rX /var/log/nginx   # or /var/log/httpd
  sudo systemctl edit linuxlens    # add the two lines below
  #   [Service]
  #   SupplementaryGroups=linuxlens-logs
  sudo systemctl restart linuxlens
  ```

  Drop-ins made with `systemctl edit` are kept across upgrades.
- **Custom log locations** (per-site logs, `/srv/...`): set `LINUXLENS_WEB_LOGS`.
- **Behind a CDN or load balancer**: configure `real_ip` (Nginx) or `mod_remoteip` (Apache) so logs contain real client IPs.

## Useful commands

```sh
sudo systemctl status linuxlens --no-pager
sudo journalctl -u linuxlens -n 50 --no-pager
curl -s http://127.0.0.1:9070/api/health?format=text   # data-source status
sudo systemd-analyze security linuxlens                # sandbox score
```

## Troubleshooting

- **Connection refused**: check `LINUXLENS_LISTEN` (the default `127.0.0.1` only accepts local connections), then the server firewall and the cloud firewall.
- **403 "this address is not allowed"**: add your IP to `LINUXLENS_ALLOW`. Your public IP may have changed.
- **421 "unrecognised host name"**: open the dashboard by IP, or add the name to `LINUXLENS_ALLOWED_HOSTS`.
- **SSH history unavailable or partial**: `sudo journalctl -u linuxlens -n 50`; make sure the unit still has `SupplementaryGroups=systemd-journal`. Journal retention also limits how far back history goes.
- **Website requests unavailable**: see the distribution notes above, or set `LINUXLENS_WEB_LOGS`.
- **Failed services partial, with a D-Bus error**: re-run the installer so the service uses the `linuxlens` user instead of `DynamicUser`, then `sudo systemctl restart linuxlens`. Check `systemctl status dbus.socket` if the error says the bus does not exist.
- **Location partial**: a source failed; Hardware & health lists each source and why. For cloud metadata: the service did not answer within 2 seconds. Check that an `IPAddressDeny` drop-in or a host firewall does not block `169.254.169.254`, and on AWS that IMDS is enabled (hop limit 1 is fine).
- **Package updates partial**: the package tool could not run as the `linuxlens` user (common with root-only dnf caches). Counts stay unavailable; nothing else is affected.

## Development

```sh
go test -race ./...            # unit tests (fixture-based; no real sensors or cloud needed)
gofmt -l . && go vet ./...     # formatting and static checks
shellcheck install.sh
go run ./cmd/linuxlens         # http://127.0.0.1:9070 (non-Linux machines show a preview with example data)
```

Layout: `cmd/linuxlens` (flags, embedded web UI in `assets/`), `internal/monitor` (collectors and log parsers, tests with fixtures in `testdata/`), `internal/server` (HTTP API, allowlist, host check), `deploy/` (systemd unit embedded in the binary, example settings), `install.sh`.

**Releasing:** push a tag such as `v1.0.0`. The release workflow tests, builds every platform with the latest stable Go, attaches `install.sh` and `checksums.txt`, and publishes build-provenance attestations (verify with `gh attestation verify linuxlens-linux-amd64 -R Cipl2026/linuxlens`). Until the first tag is pushed, the installer has nothing to download and falls back to building from source.
