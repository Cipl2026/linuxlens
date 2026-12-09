package main

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"linuxlens/internal/monitor"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed assets/*
var assets embed.FS

func main() {
	address := flag.String("listen", "127.0.0.1:9070", "HTTP listen address")
	flag.Parse()
	host, _, err := net.SplitHostPort(*address)
	if err != nil {
		log.Fatal(err)
	}
	token := os.Getenv("LINUXLENS_TOKEN")
	ip := net.ParseIP(host)
	if (ip == nil || !ip.IsLoopback()) && len(token) < 24 {
		log.Fatal("Remote listening requires LINUXLENS_TOKEN with at least 24 characters")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var mu sync.RWMutex
	var latest monitor.Snapshot
	history := []monitor.Snapshot{}
	collector := &monitor.Collector{}
	collect := func() {
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		s := collector.Collect(c)
		mu.Lock()
		latest = s
		history = append(history, s)
		if len(history) > 360 {
			history = history[len(history)-360:]
		}
		mu.Unlock()
	}
	collect()
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				collect()
			}
		}
	}()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/snapshot", func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		defer mu.RUnlock()
		json.NewEncoder(w).Encode(latest)
	})
	mux.HandleFunc("/api/history", func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		defer mu.RUnlock()
		type point struct {
			Time   time.Time      `json:"time"`
			CPU    float64        `json:"cpu"`
			Memory monitor.Memory `json:"memory"`
			DiskUsed float64      `json:"diskUsed"`
		}
		p := []point{}
		for _, s := range history {
			used := -1.0
			for _, disk := range s.Disks { if disk.Mount == "/" && disk.Total > 0 { used = 100 * float64(disk.Total-disk.Free) / float64(disk.Total); break } }
			p = append(p, point{s.Time, s.CPU, s.Memory, used})
		}
		json.NewEncoder(w).Encode(p)
	})
	sub, _ := fs.Sub(assets, "assets")
	mux.Handle("/", http.FileServer(http.FS(sub)))
	server := &http.Server{Addr: *address, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != "GET" {
			http.Error(w, "Method not allowed", 405)
			return
		}
		if token != "" {
			_, password, ok := r.BasicAuth()
			if !ok || subtle.ConstantTimeCompare([]byte(password), []byte(token)) != 1 {
				w.Header().Set("WWW-Authenticate", `Basic realm="LinuxLens"`)
				http.Error(w, "Authentication required", 401)
				return
			}
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Content-Type", "application/json")
		}
		mux.ServeHTTP(w, r)
	})}
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		server.Shutdown(c)
	}()
	fmt.Printf("LinuxLens listening on http://%s\n", *address)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}