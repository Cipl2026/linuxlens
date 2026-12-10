package main

import (
	"context"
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
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed assets/*
var assets embed.FS

type dashboardVisit struct {
	IP        string    `json:"ip"`
	PageLoads int       `json:"pageLoads"`
	Browser   string    `json:"browser"`
	Device    string    `json:"device"`
	LastSeen  time.Time `json:"lastSeen"`
}

func main() {
	address := flag.String("listen", "127.0.0.1:9070", "HTTP listen address")
	flag.Parse()
	_, _, err := net.SplitHostPort(*address)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var mu sync.RWMutex
	var collectMu sync.Mutex
	var visitsMu sync.RWMutex
	visits := map[string]dashboardVisit{}
	var latest monitor.Snapshot
	history := []monitor.Snapshot{}
	collector := &monitor.Collector{}
	collect := func(force bool) {
		collectMu.Lock()
		defer collectMu.Unlock()
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		s := collector.Collect(c, force)
		mu.Lock()
		latest = s
		history = append(history, s)
		if len(history) > 360 {
			history = history[len(history)-360:]
		}
		mu.Unlock()
	}
	collect(true)
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				collect(false)
			}
		}
	}()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/snapshot", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("refresh") == "1" {
			collect(true)
		}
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
	mux.HandleFunc("/api/visitors", func(w http.ResponseWriter, r *http.Request) {
		visitsMu.RLock()
		defer visitsMu.RUnlock()
		list := make([]dashboardVisit, 0, len(visits))
		for _, visit := range visits {
			list = append(list, visit)
		}
		sort.Slice(list, func(i, j int) bool { return list[i].LastSeen.After(list[j].LastSeen) })
		json.NewEncoder(w).Encode(list)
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
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Content-Type", "application/json")
		}
		if r.URL.Path == "/" {
			ip, _, splitErr := net.SplitHostPort(r.RemoteAddr)
			if splitErr != nil {
				ip = r.RemoteAddr
			}
			browser, device := monitor.ClientDetails(r.UserAgent())
			visitKey := ip + "\x00" + browser + "\x00" + device
			visitsMu.Lock()
			visit := visits[visitKey]
			visit.IP = ip
			visit.PageLoads++
			visit.Browser = browser
			visit.Device = device
			visit.LastSeen = time.Now()
			visits[visitKey] = visit
			if len(visits) > 50 {
				oldestKey := ""
				var oldest time.Time
				for key, oldVisit := range visits {
					if key != visitKey && (oldestKey == "" || oldVisit.LastSeen.Before(oldest)) {
						oldestKey, oldest = key, oldVisit.LastSeen
					}
				}
				if oldestKey != "" {
					delete(visits, oldestKey)
				}
			}
			visitsMu.Unlock()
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
