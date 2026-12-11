# LinuxLens

Read-only Linux server dashboard for CPU, RAM, disk, logins, SSH history, network connections, services, and processes. Install on Ubuntu/Debian; Go and Make are not required.

## Install

Run on the Linux server you want to monitor:

```sh
sudo apt update
sudo apt install -y git curl ca-certificates tar
git clone https://github.com/Cipl2026/linuxlens.git linuxlens-source
cd linuxlens-source
sudo ./install.sh
```

The installer builds the right CPU version, installs a system service, and starts LinuxLens on port `9070`. If Go is missing or older than 1.22, it downloads a temporary compiler.

## Open the dashboard

```text
http://SERVER_IP:9070
```

For Tailscale, use `http://TAILSCALE_IP:9070`. There is no dashboard login. Restrict TCP `9070` to your IP or Tailscale network in the cloud firewall. The installer opens it in UFW when UFW is active.

## Update an existing install

```sh
cd ~/linuxlens-source
git pull
sudo ./install.sh
```

## Useful commands

```sh
sudo systemctl status linuxlens --no-pager
sudo journalctl -u linuxlens -n 50 --no-pager
sudo systemctl restart linuxlens
sudo systemctl stop linuxlens
```

Uninstall:

```sh
sudo systemctl disable --now linuxlens
sudo rm -f /etc/systemd/system/linuxlens.service /usr/local/bin/linuxlens
sudo systemctl daemon-reload
```

## Readings

- **Overview:** server name, OS, kernel, CPU, memory, storage, and alerts.
- **Users & logins:** current sessions and terminal processes; SSH successes/failures from the last 24 hours. IP totals are grouped counts; the event list shows up to 100 recent entries.
- **IPs & internet:** current TCP connections. Nginx/Apache logs can add website counts and approximate browser/device details.
- **RAM & storage:** CPU, memory, disk, swap, and up to one hour of in-memory history.
- **Apps & services:** failed systemd services and top memory-using processes.

SSH source IP does not identify the client computer, its OS, or browser. Session process names are a current snapshot; completed commands and files accessed are not recorded. Website details need readable Nginx/Apache access logs.

## Troubleshooting

- **Connection refused:** `sudo systemctl status linuxlens --no-pager`; check TCP `9070` in both UFW and the cloud firewall.
- **SSH history is empty:** check `sudo journalctl -u linuxlens -n 50 --no-pager`, then refresh. History depends on retained system journal/auth logs.
- **Go download fails:** the server needs internet access to `go.dev` when building from source with old or missing Go.
