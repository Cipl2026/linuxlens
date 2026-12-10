# LinuxLens

LinuxLens is a small, read-only dashboard for checking a Linux server from your browser. It shows CPU, memory, disk, active logins, SSH authentication events, open network connections, failed systemd services, and the processes using the most memory.

The agent runs on the Linux machine being monitored. You do not need to install Go, Make, Docker, Node.js, a database, or a separate web server. The installer builds LinuxLens automatically if a prebuilt release is not available.

## Install on Ubuntu or Debian

Connect to the server over SSH, then run these commands **on the server**:

```sh
sudo apt update
sudo apt install -y git curl ca-certificates
git clone https://github.com/Cipl2026/linuxlens.git linuxlens-source
cd linuxlens-source
sudo ./install.sh
```

The installer detects `x86_64` or `arm64`, builds the matching LinuxLens binary, installs it as a system service, and starts it on port `9070`. It also enables the service to start again after a reboot. You do not need to type Go build commands or install Go yourself. If the server has Go 1.18 or no Go, the installer downloads a temporary Go compiler for the build and removes it afterwards.

Check that LinuxLens is running:

```sh
sudo systemctl status linuxlens --no-pager
```

Then open this in your browser, replacing the example address with your server's IP:

```text
http://SERVER_IP:9070
```

There is no dashboard username, password, or token. The installer opens TCP port `9070` in UFW when UFW is active. If your cloud provider has a separate network firewall, allow TCP `9070` there too.

### If `linuxlens-source` already exists

Use the existing checkout instead of cloning it again:

```sh
cd ~/linuxlens-source
git pull
sudo ./install.sh
```

The installer replaces the LinuxLens program and systemd service in place. It also removes the old generated dashboard token settings used by previous versions.

## Keep the dashboard private

LinuxLens has no sign-in. Anyone who can reach port `9070` can view server details, including usernames, active login sources, network peers, and system health. In your cloud firewall, restrict inbound TCP `9070` to your own IP address or private network. If you use Tailscale, allow access only from your tailnet and open `http://TAILSCALE_SERVER_IP:9070` from a connected device.

The dashboard uses HTTP, so do not expose it to the whole public internet. LinuxLens does not change your cloud firewall rules; UFW may be opened by the installer if it is already active.

## Manage LinuxLens

Check service status:

```sh
sudo systemctl status linuxlens --no-pager
```

View recent service logs:

```sh
sudo journalctl -u linuxlens -n 50 --no-pager
```

Restart or stop the dashboard:

```sh
sudo systemctl restart linuxlens
sudo systemctl stop linuxlens
```

Uninstall LinuxLens:

```sh
sudo systemctl disable --now linuxlens
sudo rm -f /etc/systemd/system/linuxlens.service
sudo rm -f /usr/local/bin/linuxlens
sudo systemctl daemon-reload
```

## What the dashboard shows

### Server overview

The overview identifies the server and summarizes its current CPU, memory, storage, and login-session readings. It highlights thresholds and failed services that may need a closer look.

### Users & logins

Shows current login sessions with the username, terminal, login time, idle time, login PID, and source reported by Linux. It also lists current process names attached to each terminal, without command arguments. This is a snapshot of terminal activity: it cannot show commands that already finished, files read, or every network request. A remote source address does not identify the person, device name, operating system, or SSH client by itself.

The successful and failed SSH history covers the last 24 hours. Its IP totals count parsed events in that window, while the detail table shows up to the 100 most recent rows. These historical attempts are separate from the current-session list. Remote source ports and public-key fingerprints are shown when the system journal includes them.

SSH history is read from the system journal, with `/var/log/auth.log` as a fallback. The service is given read access to the system journal and the `adm` group so these readings work on standard Ubuntu and Debian installations.

### IPs & internet

Shows current established TCP connections with local and remote ports. Common ports are labelled with a likely service, such as SSH or HTTPS. These are live connections, not a history of website visits. A TCP peer by itself does not reveal which browser or device is behind an address.

When Nginx or Apache access logs are available, LinuxLens also counts recent website requests and reads the User-Agent field when the log uses the standard combined format. It can then show an approximate browser and device/operating system. A proxy or NAT can make several devices appear under one logged IP address.

### RAM & storage

Shows CPU use, available memory, filesystem capacity, swap use, and up to one hour of resource history. The history is held in memory and resets when LinuxLens restarts.

### Apps & services

Shows services that systemd currently marks as failed and the top 12 processes by resident memory use. A failed optional service does not necessarily mean the server is unavailable.

## Refresh behavior

The dashboard refreshes automatically every 10 seconds. Clicking **Refresh** requests a new server sample immediately, including current SSH and web activity. The LinuxLens service itself does not make changes to the server.

## Optional: install a published release without cloning

After a LinuxLens GitHub Release has been published, you can install its prebuilt binary with one command:

```sh
curl -fsSL https://raw.githubusercontent.com/Cipl2026/linuxlens/main/install.sh | sudo bash -s -- Cipl2026/linuxlens
```

This downloads the release matching the server's CPU architecture. The clone-and-install instructions above work without a published release.

## Manual run

To run LinuxLens directly without installing a system service, download the binary for your Linux architecture from the [latest release](https://github.com/Cipl2026/linuxlens/releases/latest). On an Intel or AMD 64-bit server, use `linuxlens-linux-amd64`; on a 64-bit ARM server, use `linuxlens-linux-arm64`.

Make it executable and run it:

```sh
chmod +x linuxlens-linux-amd64
./linuxlens-linux-amd64
```

By default, a manually started binary listens on `127.0.0.1:9070`, which is accessible only on that machine. To intentionally make it reachable through the server's network interface, run:

```sh
./linuxlens-linux-amd64 -listen 0.0.0.0:9070
```

Because there is no sign-in, only do this when your firewall limits who can connect. Press **Ctrl+C** to stop a manually started process.

## Build from source (optional)

Most users should use the installer. If you want to build LinuxLens yourself, install Go 1.22 or newer and Make, clone the project, and run:

```sh
git clone https://github.com/Cipl2026/linuxlens.git
cd linuxlens
make linux
```

The `dist/` folder will contain binaries for Linux `amd64` and `arm64`. A GitHub Actions workflow can publish these binaries when a maintainer pushes a version tag.

## Troubleshooting

**The browser says “connection refused.”** Check that the service is active with `sudo systemctl status linuxlens --no-pager`. Confirm that TCP `9070` is allowed by both the server firewall and the cloud firewall, and use the correct server IP.

**The installer says the Go version is too old.** The current installer downloads a temporary Go 1.22.12 compiler when the server has no Go 1.22+; it does not need the server's installed Go version. Make sure the server can reach `go.dev` and has `curl` and `tar` available.

**The page shows no SSH attempts.** SSH events appear after the server writes them to the system journal or auth log. The current installer grants journal and `adm` read access. After installing an updated version, restart the service and click **Refresh**. The journal may not retain events older than its configured retention period.

**The current TCP table does not show a browser or device.** TCP connections only provide addresses and ports. The separate “Browsers accessing this dashboard” table reads the browser's User-Agent when someone opens LinuxLens; website client details need an Nginx or Apache access log with a User-Agent field.

**The website request table is empty or unavailable.** LinuxLens checks standard Nginx and Apache log paths. The service needs read access to the log, and custom paths or formats may not be recognized.

**A service is marked failed.** Review its name and detail before taking action. Some update-related services are optional and do not necessarily affect server availability.

LinuxLens is read-only: it displays collected information but does not restart other services, change accounts, or modify server configuration beyond its own installer and service.
