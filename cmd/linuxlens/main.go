// Command linuxlens serves a read-only dashboard for the Linux server it runs on.
package main

import (
	"context"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"linuxlens/deploy"
	"linuxlens/internal/monitor"
	"linuxlens/internal/server"
)

//go:embed assets/*
var assets embed.FS

// version is set at build time with -ldflags "-X main.version=v1.2.3".
var version = "dev"

func env(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" {
		return fallback
	}
	b, err := strconv.ParseBool(strings.TrimSpace(v))
	if err != nil {
		log.Printf("ignoring %s=%q: not true/false", key, v)
		return fallback
	}
	return b
}

func main() {
	listen := flag.String("listen", env("LINUXLENS_LISTEN", "127.0.0.1:9070"), "address:port to listen on (env LINUXLENS_LISTEN)")
	allow := flag.String("allow", env("LINUXLENS_ALLOW", ""), "comma-separated client IPs/CIDRs allowed; empty allows any (env LINUXLENS_ALLOW)")
	allowedHosts := flag.String("allowed-hosts", env("LINUXLENS_ALLOWED_HOSTS", ""), "extra Host names accepted, comma-separated (env LINUXLENS_ALLOWED_HOSTS)")
	webLogs := flag.String("web-logs", env("LINUXLENS_WEB_LOGS", ""), "comma-separated access log globs (env LINUXLENS_WEB_LOGS)")
	probes := flag.Bool("probes", envBool("LINUXLENS_PROBES", true), "run DNS and internet checks once a minute (env LINUXLENS_PROBES)")
	dnsProbe := flag.String("dns-probe", env("LINUXLENS_DNS_PROBE", "example.com"), "host name resolved by the DNS check (env LINUXLENS_DNS_PROBE)")
	tcpProbe := flag.String("tcp-probe", env("LINUXLENS_TCP_PROBE", "1.1.1.1:443"), "host:port dialled by the internet check (env LINUXLENS_TCP_PROBE)")
	cloudMetadata := flag.Bool("cloud-metadata", envBool("LINUXLENS_CLOUD_METADATA", true), "ask the detected cloud provider's link-local metadata service for the region (env LINUXLENS_CLOUD_METADATA)")
	packageUpdates := flag.Bool("package-updates", envBool("LINUXLENS_PACKAGE_UPDATES", true), "count pending OS updates with read-only package-manager queries (env LINUXLENS_PACKAGE_UPDATES)")
	location := flag.String("location", env("LINUXLENS_LOCATION", ""), "administrator's description of where this server is, e.g. \"Frankfurt, rack 12\" (env LINUXLENS_LOCATION)")
	geoclue := flag.Bool("geoclue", envBool("LINUXLENS_GEOCLUE", true), "ask GeoClue2 on the system D-Bus when it is already running and allows LinuxLens (env LINUXLENS_GEOCLUE)")
	ipGeo := flag.String("ip-geolocation", env("LINUXLENS_IP_GEOLOCATION", "off"), "off, or ipinfo to estimate location from the public IP via ipinfo.io (env LINUXLENS_IP_GEOLOCATION)")
	precision := flag.String("location-precision", env("LINUXLENS_LOCATION_PRECISION", "coarse"), "coordinates shown: hidden, coarse (about 11 km) or accuracy (env LINUXLENS_LOCATION_PRECISION)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	printUnit := flag.Bool("print-unit", false, "print the systemd unit file and exit")
	check := flag.Bool("check", false, "validate the settings and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("linuxlens", version)
		return
	}
	if *printUnit {
		fmt.Print(deploy.Unit)
		return
	}
	if _, _, err := net.SplitHostPort(*listen); err != nil {
		log.Fatalf("invalid -listen %q: %v", *listen, err)
	}
	allowNets, err := server.ParseCIDRs(*allow)
	if err != nil {
		log.Fatal(err)
	}
	if _, _, err := net.SplitHostPort(*tcpProbe); err != nil {
		log.Fatalf("invalid -tcp-probe %q: %v", *tcpProbe, err)
	}

	switch *precision {
	case monitor.PrecisionHidden, monitor.PrecisionCoarse, monitor.PrecisionAccuracy:
	default:
		log.Fatalf("invalid -location-precision %q: use hidden, coarse or accuracy", *precision)
	}
	switch strings.ToLower(strings.TrimSpace(*ipGeo)) {
	case "", "off", "false", "ipinfo":
	default:
		log.Fatalf("invalid -ip-geolocation %q: use off or ipinfo", *ipGeo)
	}
	if strings.EqualFold(strings.TrimSpace(*ipGeo), "false") {
		*ipGeo = "off"
	}

	if *check {
		fmt.Println("settings OK")
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	collector := monitor.NewCollector(monitor.Config{
		Version:           version,
		WebLogGlobs:       server.SplitList(*webLogs),
		Probes:            *probes,
		DNSProbeHost:      *dnsProbe,
		TCPProbeAddr:      *tcpProbe,
		CloudMetadata:     *cloudMetadata,
		PackageUpdates:    *packageUpdates,
		Location:          *location,
		GeoClue:           *geoclue,
		IPGeolocation:     *ipGeo,
		LocationPrecision: *precision,
	})
	collector.StartBackground(ctx)
	sub, err := fs.Sub(assets, "assets")
	if err != nil {
		log.Fatal(err)
	}
	srv := server.New(collector, sub, server.Options{Version: version, Allow: allowNets, AllowedHosts: server.SplitList(*allowedHosts)})
	go srv.Run(ctx)

	httpServer := &http.Server{
		Addr:              *listen,
		Handler:           srv.Handler(ctx),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(c)
	}()

	access := "any client"
	if len(allowNets) > 0 {
		access = "clients in " + *allow + " (and loopback)"
	}
	log.Printf("LinuxLens %s listening on http://%s for %s", version, *listen, access)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
