# LinuxLens

**A clear, read-only dashboard for your Linux computer or server.**

LinuxLens shows whether a machine is busy, how much memory and disk space it has, who is logged in, which services have failed, and what network activity is visible. Open the dashboard in your web browser; you do not need to install a database, Docker, Node.js, or a separate web server.

## Before you start

LinuxLens must run **on the Linux machine you want to monitor**. It is designed for Linux distributions that use `systemd` and `/proc`, such as Ubuntu and Debian.

If the server has no desktop or browser, that is okay: run LinuxLens on the server and open its dashboard link from your own computer. Starting LinuxLens on macOS only shows a local preview; it does not collect readings from a Linux server. Windows is not a supported monitoring host.

## Quick install on Ubuntu or Debian

If you have not downloaded the project onto your server yet, run these commands in the server terminal:

```sh
git clone https://github.com/Cipl2026/linuxlens.git
cd linuxlens
sudo ./install.sh
```

The installer detects the server's CPU architecture, builds the program, installs it as a restricted systemd service, and starts it. If Go is missing, it installs Go using Ubuntu/Debian's package manager. You do not have to install Make or type separate build commands.

If a GitHub Release has already been published, you can install its prebuilt binary directly without cloning the project or building it. This command downloads the latest release for the server's architecture and sets up the same systemd service:

```sh
curl -fsSL https://raw.githubusercontent.com/Cipl2026/linuxlens/main/install.sh | sudo bash -s -- Cipl2026/linuxlens
```

Check that the service started:

```sh
sudo systemctl status linuxlens --no-pager
```

The installer sets LinuxLens to start automatically after a reboot and prints the dashboard token once. Open `http://SERVER_PUBLIC_IP:9070` in your browser, replace `SERVER_PUBLIC_IP` with the server's public IP, then enter username `linuxlens` and the password/token printed by the installer. Save the token somewhere safe.

If your cloud provider uses a network firewall, allow inbound TCP port `9070` there. The installer also adds a UFW allow rule when UFW is already active.

The checkout-based installer builds from source; the direct `curl` installer uses the latest published release. If you are installing from source, the installer may use `apt` to install Go when it is missing. It does not install Make.

## Manual download and run

Open [the latest release](../../releases/latest) and find the **Assets** section. Download the file that matches the Linux machine you want to monitor:

| Linux machine | Release file |
| --- | --- |
| Intel or AMD, 64-bit (`x86_64`) | `linuxlens-linux-amd64` |
| ARM, 64-bit (`aarch64` or `arm64`) | `linuxlens-linux-arm64` |

Not sure which one you need? On the Linux machine, run:

```sh
uname -m
```

Choose `amd64` if it prints `x86_64`. Choose `arm64` if it prints `aarch64` or `arm64`.

> If the release page has no binary files yet, build them yourself with [Build from source](#build-from-source). A release needs to be published with these files attached before the download links are available.

## Run the downloaded file

Open a terminal on the Linux machine. Go to the folder where you downloaded the file. For example, if it is in `Downloads`:

```sh
cd ~/Downloads
```

For an Intel or AMD 64-bit machine, run:

```sh
chmod +x linuxlens-linux-amd64
./linuxlens-linux-amd64
```

For an ARM 64-bit machine, run:

```sh
chmod +x linuxlens-linux-arm64
./linuxlens-linux-arm64
```

`chmod +x` lets Linux run the downloaded program. The second command starts LinuxLens. You should see a message that it is listening at `http://127.0.0.1:9070`.

Keep this terminal open while you use the dashboard. On a Linux computer with a browser, open [http://127.0.0.1:9070](http://127.0.0.1:9070). To stop LinuxLens, return to the terminal and press **Ctrl+C**.

LinuxLens normally runs as your current Linux account and does not need `sudo`.

## View a remote server from your computer

The installer opens the dashboard on port `9070` and protects it with a random token. Visit `http://SERVER_PUBLIC_IP:9070` and sign in with username `linuxlens` and the token printed during install. If the page does not load, check that TCP port `9070` is allowed in the server's cloud firewall and UFW.

### Optional: use an SSH tunnel instead

An SSH tunnel keeps port `9070` private and avoids exposing the dashboard port publicly. Use two terminal windows: one to keep LinuxLens running on the server, and one on your own computer for the tunnel.

### Terminal 1: start LinuxLens on the server

Connect to the server over SSH:

```sh
ssh USERNAME@SERVER_ADDRESS
```

Replace `USERNAME` with your Linux login name and `SERVER_ADDRESS` with your server's IP address or hostname. In this server terminal, go to the folder containing the downloaded binary, then start it. Example for an Intel/AMD server:

```sh
cd ~/Downloads
chmod +x linuxlens-linux-amd64
./linuxlens-linux-amd64
```

Leave this terminal open with LinuxLens running.

### Terminal 2: open the SSH tunnel on your own computer

Open another terminal **on your own computer** (Mac, Linux, or another computer with SSH) and run:

```sh
ssh -N -L 9071:127.0.0.1:9070 USERNAME@SERVER_ADDRESS
```

Use the same login name and server address. Keep this second terminal open too. Now open [http://127.0.0.1:9071](http://127.0.0.1:9071) in your computer's browser. The browser connects through SSH to LinuxLens on the server.

When you are finished, press **Ctrl+C** in the tunnel terminal. To stop LinuxLens, press **Ctrl+C** in the server terminal as well.

For example, if your Linux username is `ubuntu` and your server address is `192.0.2.10`, the tunnel command is:

```sh
ssh -N -L 9071:127.0.0.1:9070 ubuntu@192.0.2.10
```

`192.0.2.10` is only an example address. Replace it with your own server's address.

## What the dashboard tells you

### Server overview

The overview is a quick status check: which machine is reporting, whether any readings need attention, and the latest CPU, memory, disk, and login-session readings.

### Users & logins

Shows who is logged in right now, local accounts that have a login shell, and SSH login successes or failures found in the system journal over the last 24 hours. A current login session is not necessarily an SSH session.

### IPs & internet

Shows currently open TCP connections, network data counters, and simple DNS and internet connection checks. If supported Nginx or Apache access logs are present and readable, it also shows website requests by IP and 4xx/5xx responses from the last 24 hours.

### RAM & storage

Shows CPU use, available memory, disk space, and swap. The chart tracks CPU use, RAM used, and root disk use for up to one hour after LinuxLens starts.

### Apps & services

Shows systemd services currently marked as failed and up to 12 processes using the most resident memory. A failed service may be optional; LinuxLens labels common update services as low priority to make that clearer.

### Setup & data sources

Explains where readings come from and lists collection notes, such as when a log file cannot be read.

The dashboard refreshes every 10 seconds. Resource chart history is held in memory and clears when LinuxLens restarts.

## Build from source

You can build the Linux downloads yourself on Linux or macOS. Install **Go 1.22 or newer** and `make`. Clone the repository:

```sh
git clone https://github.com/Cipl2026/linuxlens.git
cd linuxlens
make linux
```

The build creates both Linux binaries in the `dist/` folder:

```text
dist/linuxlens-linux-amd64
dist/linuxlens-linux-arm64
```

Copy the matching binary to your Linux machine, then follow the run instructions above. For example, from your own computer you can copy the amd64 binary to a server with:

```sh
scp dist/linuxlens-linux-amd64 USERNAME@SERVER_ADDRESS:~/linuxlens-linux-amd64
```

Then connect to the server, run `chmod +x ~/linuxlens-linux-amd64`, and start it with `~/linuxlens-linux-amd64`.

To build and run directly on a Linux computer instead:

```sh
make build
./dist/linuxlens
```

### Publish a release (project maintainers)

The GitHub Actions workflow builds both Linux binaries and attaches them to a release whenever a version tag is pushed. After pushing your code to GitHub, create and push a version tag:

```sh
git tag v0.1.0
git push origin v0.1.0
```

When the workflow completes, the release assets will be available on the [Releases page](../../releases). The one-command installer above can then download them.

## Why a reading may be unavailable

LinuxLens does not make missing readings up. It shows **unavailable** when it cannot collect a value; that does not mean the value is zero.

- CPU, memory, storage, uptime, load, processes, and network counters come from Linux system information.
- SSH history comes from `journalctl` for `ssh.service`. The Linux account running LinuxLens needs permission to read those journal entries, and old entries may have been cleared by journal retention.
- Website request counts need a readable Nginx or Apache access log in a standard location. LinuxLens recognizes common log formats and reads up to 32 MiB per collection. Other web servers and custom log formats are not supported yet.
- A connection count is a snapshot of open TCP connections. It does not count website visits or past requests.
- Login-capable accounts are read from local `/etc/passwd`; this is not a list of administrators and may not include organization or directory-service accounts.
- DNS and internet checks contact `example.com` and `1.1.1.1:443`. A failed check can mean that a firewall or the destination blocked the probe; it does not prove all internet access is down.
- Failed-service priority is based on service names. A warning does not necessarily mean the whole server is unhealthy.

LinuxLens is read-only: it does not restart services, edit system settings, or change file permissions.

## Keep the dashboard private

When run manually, LinuxLens listens only on `127.0.0.1:9070`. The installer configures the systemd service to listen on port `9070` on the server's network interfaces and creates a random token for HTTP Basic authentication. You can view that token in `/etc/linuxlens/linuxlens.env` as root.

The direct link uses plain HTTP, which does not encrypt the token or dashboard traffic. For an internet-facing server, put HTTPS in front of LinuxLens or use the SSH tunnel option above. Keep the token private and restrict port `9070` in your cloud firewall to the IP addresses that need access.

## Troubleshooting

**The browser says “connection refused.”** Check that LinuxLens is active with `sudo systemctl status linuxlens --no-pager`. Then check that inbound TCP port `9070` is allowed by the server's firewall and cloud provider firewall. The address is `http://SERVER_PUBLIC_IP:9070`.

**The terminal says “Permission denied” when starting LinuxLens.** Run the matching `chmod +x` command, then try starting the binary again.

**The page opens, but SSH history or website requests are unavailable.** Open **Setup & data sources** in the dashboard. The LinuxLens account needs permission to read the relevant journal or web access log. LinuxLens will not change permissions automatically.

**Port 9070 is already being used.** Start LinuxLens on a different loopback port:

```sh
./linuxlens-linux-amd64 -listen 127.0.0.1:9072
```

For remote viewing, use the same server port in the SSH tunnel:

```sh
ssh -N -L 9071:127.0.0.1:9072 USERNAME@SERVER_ADDRESS
```
