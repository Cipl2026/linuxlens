// Command linuxlens serves a read-only dashboard for the Linux server it runs on.
package main

import (
	"context"
	"embed"
	"errors"
	"flag"
	"fmt"
	"crypto/tls"
	"io/fs"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/term"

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
		log.Fatalf("invalid %s=%q: expected true or false", key, v)
	}
	return b
}

func envFloat(key string, fallback float64) float64 {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" { return fallback }
	n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	if err != nil { log.Fatalf("invalid %s=%q: expected a number", key, v) }
	return n
}

func envInt(key string, fallback int) int {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" { return fallback }
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil { log.Fatalf("invalid %s=%q: expected an integer", key, v) }
	return n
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
	insecurePublic := flag.Bool("insecure-public", envBool("LINUXLENS_INSECURE_PUBLIC", false), "allow a non-loopback listener with no allow list and no sign-in (unsafe)")
	authUser := flag.String("auth-user", env("LINUXLENS_AUTH_USER", ""), "dashboard sign-in username (env LINUXLENS_AUTH_USER)")
	authHash := flag.String("auth-password-hash", env("LINUXLENS_AUTH_PASSWORD_HASH", ""), "bcrypt password hash (env LINUXLENS_AUTH_PASSWORD_HASH)")
	apiToken := flag.String("api-token", env("LINUXLENS_API_TOKEN", ""), "optional bearer token for API clients (env LINUXLENS_API_TOKEN)")
	sessionTTL := flag.String("session-ttl", env("LINUXLENS_SESSION_TTL", "12h"), "idle session lifetime (env LINUXLENS_SESSION_TTL)")
	hashPassword := flag.Bool("hash-password", false, "read a password from stdin and print its bcrypt hash")
	tlsCert := flag.String("tls-cert", env("LINUXLENS_TLS_CERT", ""), "TLS certificate PEM path (env LINUXLENS_TLS_CERT)")
	tlsKey := flag.String("tls-key", env("LINUXLENS_TLS_KEY", ""), "TLS private key PEM path (env LINUXLENS_TLS_KEY)")
	trustedProxies := flag.String("trusted-proxies", env("LINUXLENS_TRUSTED_PROXIES", ""), "trusted reverse proxy IPs/CIDRs (env LINUXLENS_TRUSTED_PROXIES)")
	allowLoopback := flag.Bool("allow-loopback", envBool("LINUXLENS_ALLOW_LOOPBACK", true), "always allow loopback clients when an allow list is set")
	visitorLog := flag.Bool("visitor-log", envBool("LINUXLENS_VISITOR_LOG", false), "record dashboard page visits in memory")
	requestRate := flag.Float64("request-rate", envFloat("LINUXLENS_REQUEST_RATE", 20), "per-IP request rate in requests/second")
	requestBurst := flag.Int("request-burst", envInt("LINUXLENS_REQUEST_BURST", 40), "per-IP request burst")
	maxConcurrent := flag.Int("max-concurrent", envInt("LINUXLENS_MAX_CONCURRENT", 256), "maximum concurrent HTTP requests")
	soundAlerts := flag.Bool("sound-alerts", envBool("LINUXLENS_SOUND_ALERTS", true), "play five beeps on the server speaker when internet or power fails (env LINUXLENS_SOUND_ALERTS; enabled by default)")
	flag.Parse()

	if *showVersion {
		fmt.Println("linuxlens", version)
		return
	}
	if *printUnit {
		fmt.Print(deploy.Unit)
		return
	}
	if *hashPassword {
		if err := printPasswordHash(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if _, _, err := net.SplitHostPort(*listen); err != nil {
		log.Fatalf("invalid -listen %q: %v", *listen, err)
	}
	allowNets, err := server.ParseCIDRs(*allow)
	if err != nil {
		log.Fatal(err)
	}
	proxyNets, err := server.ParseCIDRs(*trustedProxies)
	if err != nil { log.Fatalf("LINUXLENS_TRUSTED_PROXIES: %v", err) }
	authConfigured := *authUser != "" && *authHash != ""
	if (*authUser == "") != (*authHash == "") {
		log.Fatal("LINUXLENS_AUTH_USER and LINUXLENS_AUTH_PASSWORD_HASH must be set together")
	}
	if *authHash != "" {
		cost, err := bcrypt.Cost([]byte(*authHash)); if err != nil || cost > 16 {
			log.Fatal("invalid LINUXLENS_AUTH_PASSWORD_HASH: expected a bcrypt hash")
		}
	}
	ttl, err := time.ParseDuration(*sessionTTL)
	if err != nil || ttl <= 0 {
		log.Fatal("LINUXLENS_SESSION_TTL must be a positive duration such as 12h")
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		log.Fatal("LINUXLENS_TLS_CERT and LINUXLENS_TLS_KEY must be set together")
	}
	if *requestRate <= 0 || *requestBurst < 1 || *maxConcurrent < 1 { log.Fatal("request rate, burst and max concurrent values must be positive") }
	if *tlsCert != "" {
		if _, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey); err != nil {
			log.Fatalf("invalid TLS certificate/key: %v", err)
		}
	}
	if err := validateExposure(*listen, len(allowNets) > 0, authConfigured, *insecurePublic); err != nil {
		log.Fatal(err)
	}
	if isNonLoopbackListen(*listen) && !authConfigured {
		log.Printf("WARNING: LinuxLens is reachable beyond loopback without an access allow list or sign-in")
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
		SoundAlerts:      *soundAlerts,
	})
	collector.StartBackground(ctx)
	sub, err := fs.Sub(assets, "assets")
	if err != nil {
		log.Fatal(err)
	}
	srv := server.New(collector, sub, server.Options{Version: version, Allow: allowNets, AllowedHosts: server.SplitList(*allowedHosts), AuthUser: *authUser, AuthPasswordHash: *authHash, APIToken: *apiToken, SessionTTL: ttl, TrustedProxies: proxyNets, DisableLoopback: !*allowLoopback, VisitorLog: *visitorLog, RequestRate: *requestRate, RequestBurst: *requestBurst, MaxConcurrent: *maxConcurrent})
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
	var serveErr error
	if *tlsCert != "" {
		httpServer.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256},
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				cert, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey)
				if err != nil { return nil, err }
				return &cert, nil
			},
		}
		serveErr = httpServer.ListenAndServeTLS("", "")
	} else {
		serveErr = httpServer.ListenAndServe()
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		log.Fatal(serveErr)
	}
}

func printPasswordHash() error {
	var password []byte
	var err error
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, "Password: ")
		password, err = term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
	} else {
		password, err = io.ReadAll(io.LimitReader(os.Stdin, 74))
		password = []byte(strings.TrimRight(string(password), "\r\n"))
	}
	if err != nil {
		return err
	}
	if len(password) == 0 || len(password) > 72 {
		return fmt.Errorf("password must be 1 to 72 bytes")
	}
	hash, err := bcrypt.GenerateFromPassword(password, bcrypt.DefaultCost)
	for i := range password {
		password[i] = 0
	}
	if err != nil {
		return err
	}
	fmt.Println(string(hash))
	return nil
}
