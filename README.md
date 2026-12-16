# LinuxLens

A lightweight, **read-only** dashboard for one Linux server: CPU, memory, disks, who is signed in, SSH sign-in history, open ports and connections, website requests, failed services and the programs using the most memory. Every number comes with a plain-language explanation and its data source.

LinuxLens never restarts services, changes firewall rules or edits server settings. It runs as a sandboxed systemd service with no special privileges.

## Install

Run on the server you want to monitor. Go, git and build tools are **not** needed: the installer downloads a prebuilt binary for your CPU and verifies its SHA-256 checksum.

```sh
curl -fsSL https://github.com/Cipl2026/linuxlens/releases/latest/download/install.sh -o install.sh
less install.sh          # optional: read it first
sudo bash install.sh
```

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

### Upgrade, pin a version, uninstall

```sh
sudo bash install.sh                     # upgrade to the latest release; settings are kept
sudo bash install.sh --version v1.2.0    # install a specific release
sudo bash install.sh --uninstall         # remove service and binary (keeps /etc/linuxlens)
sudo bash install.sh --uninstall --purge # also remove settings
```

### Build from source (optional)

```sh
git clone https://github.com/Cipl2026/linuxlens.git && cd linuxlens
sudo bash install.sh --from-source
```

If the server's Go is missing or older than the version in `go.mod`, the installer downloads a temporary Go toolchain from go.dev, checks its SHA-256, uses it for this build only and deletes it afterwards. The installer also falls back to a source build automatically when it runs from a checkout and no release can be downloaded.

## Access and security

LinuxLens has **no sign-in page**. Anyone who can load it sees usernames, source IPs, SSH key fingerprints, open ports, process names and software versions, which is useful information for an attacker. Decide who can reach it:

| Option | Setting | Notes |
|---|---|---|
| **SSH tunnel (most private)** | `LINUXLENS_LISTEN=127.0.0.1:9070` | Nothing is exposed. From your computer: `ssh -L 9070:127.0.0.1:9070 you@server`, then open `http://localhost:9070`. |
| **Private network** (Tailscale, WireGuard, VPC) | `LINUXLENS_LISTEN=100.x.y.z:9070` | Only reachable on that address. |
| **Public IP, your addresses only** | `LINUXLENS_LISTEN=0.0.0.0:9070` and `LINUXLENS_ALLOW=203.0.113.5` | LinuxLens refuses every other client. Also restrict TCP 9070 in your cloud firewall. |

Built-in protections:

- **IP allowlist** (`LINUXLENS_ALLOW`): requests from other addresses get `403`. Loopback is always allowed so SSH tunnels work. Behind a reverse proxy, every request comes from the proxy, so restrict access at the proxy instead.
- **Host-name check**: requests must use an IP address, `localhost`, the server's hostname or a name in `LINUXLENS_ALLOWED_HOSTS`. This blocks DNS-rebinding attacks, where a website you visit tries to read a dashboard on your private network.
- **No firewall changes by default.** The installer prints the exact UFW or firewalld command instead. `--open-firewall` adds rules **only** for the `--allow` addresses, never for "anywhere". Older installers ran `ufw allow 9070/tcp`; the installer warns if that rule still exists (`sudo ufw delete allow 9070/tcp` removes it).
- **Forced refresh is rate-limited** (one full re-read per 15 seconds), so visitors cannot make the server re-scan logs continuously.
- The dashboard is plain HTTP. Over the internet, prefer an SSH tunnel or VPN. If you put it behind a TLS reverse proxy, bind LinuxLens to `127.0.0.1` and add any sign-in at the proxy.
- Optional extra layer, enforced by systemd: `sudo systemctl edit linuxlens` and add `IPAddressDeny=any` plus `IPAddressAllow=localhost 203.0.113.5`. This also blocks the outbound internet checks unless you allow their targets or set `LINUXLENS_PROBES=false`.

## Settings

Settings live in `/etc/linuxlens/linuxlens.env` and survive upgrades. After editing, run `sudo systemctl restart linuxlens`. See [`deploy/linuxlens.env.example`](deploy/linuxlens.env.example).

| Variable | Default | Meaning |
|---|---|---|
| `LINUXLENS_LISTEN` | `127.0.0.1:9070` | Address and port to listen on. |
| `LINUXLENS_ALLOW` | empty (any client) | Comma-separated client IPs/CIDRs allowed. |
| `LINUXLENS_ALLOWED_HOSTS` | empty | Extra host names for the address bar, e.g. `monitor.example.com`, `*.tailnet.ts.net`. |
| `LINUXLENS_WEB_LOGS` | standard Nginx/Apache paths | Comma-separated access-log globs. |
| `LINUXLENS_PROBES` | `true` | DNS and internet checks, once a minute. |
| `LINUXLENS_DNS_PROBE` / `LINUXLENS_TCP_PROBE` | `example.com` / `1.1.1.1:443` | Targets of those checks. |

The same options exist as flags (`linuxlens -help`).

## What each page shows, and where it comes from

| Page | Readings | Source | Needs |
|---|---|---|---|
| Overview, RAM & storage | CPU, load, memory, swap, disks (space and inodes), 1-hour history | `/proc`, `statfs` | Nothing special |
| Users & logins: live | Who is signed in now and which programs run in their terminals | `who -u`, falling back to `loginctl` | Readable `/run/utmp` or systemd-logind |
| Users & logins: history | SSH sign-ins over 24 hours: **successful**, **failed** (wrong password or key) and **rejected** (unknown users, scanners, connections closed before authentication) | systemd journal, falling back to `/var/log/auth.log` or `/var/log/secure` | `systemd-journal` group (set in the service) |
| IPs & internet | Listening ports, current TCP connections (inbound/outbound), traffic rate per interface, DNS and internet checks | `/proc/net` | Nothing special |
| IPs & internet: website | Requests, 4xx/5xx, bots and scripts, top client IPs and paths (query strings removed) | Nginx/Apache access logs, read incrementally | Readable logs (see below) |
| Apps & services | Failed systemd units with a priority; programs grouped by name with total memory | `systemctl --failed`, `/proc` | systemd |

Each section shows its source and when it was read. When something is unavailable, the page says why and what to check, and **Overview → Reading notes** lists the status of every source.

Things LinuxLens deliberately does not claim: an IP address does not identify a person or device; a TCP connection is not a website visit; browser and device are guesses from the User-Agent; bot detection is approximate; the commands people typed and files they opened are not recorded.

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

## Development

```sh
make test       # go test -race ./...
make lint       # gofmt, go vet, shellcheck
make run        # http://127.0.0.1:9070 (non-Linux machines show a preview with example data)
make release    # all release binaries + checksums.txt in dist/
```

Layout: `cmd/linuxlens` (flags, embedded web UI in `assets/`), `internal/monitor` (collectors and log parsers, tests with fixtures in `testdata/`), `internal/server` (HTTP API, allowlist, host check), `deploy/` (systemd unit embedded in the binary, example settings), `install.sh`.

**Releasing:** push a tag such as `v1.0.0`. The release workflow tests, builds every platform with the latest stable Go, attaches `install.sh` and `checksums.txt`, and publishes build-provenance attestations (verify with `gh attestation verify linuxlens-linux-amd64 -R Cipl2026/linuxlens`). Until the first tag is pushed, the installer has nothing to download and falls back to building from source.
