package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8080", "panel/API address (HTTP unless -cert/-key are set)")
	trustedProxiesCSV := flag.String("trusted-proxy", "127.0.0.0/8,::1/128", "comma-separated CIDRs allowed to set X-Forwarded-For (e.g. Cloudflare Tunnel local proxy)")
	dataPath := flag.String("data", "data.json", "state file")
	upstreamsCSV := flag.String("upstream", "1.1.1.1:53,8.8.8.8:53", "comma-separated upstream DNS servers")
	adminPassword := flag.String("admin-password", "", "admin password (first run only)")
	adminPasswordFile := flag.String("admin-password-file", "", "read first-run admin password from this file")
	certFile := flag.String("cert", "", "TLS certificate file (enables HTTPS)")
	keyFile := flag.String("key", "", "TLS key file (enables HTTPS)")
	agentListen := flag.String("agent-listen", "127.0.0.1:53", "agent DNS listen address")
	agentServer := flag.String("agent-server", "", "agent DoH URL, e.g. https://dns.example.com/dns-query")
	agentToken := flag.String("agent-token", "", "agent device token")
	agentInsecure := flag.Bool("agent-insecure", false, "agent: skip TLS verification (development only)")
	agentBootstrap := flag.String("agent-bootstrap", defaultAgentBootstrap, "agent: bootstrap DNS IP:port used to resolve the DoH hostname (avoid a resolver loop)")
	agentOnly := flag.Bool("agent-only", false, "run only the local DNS agent (no panel)")
	flag.Parse()

	if *agentOnly {
		if *agentServer == "" || *agentToken == "" {
			log.Fatal("agent mode needs both -agent-server and -agent-token")
		}
		a := NewAgentWithBootstrap(*agentServer, *agentToken, *agentInsecure, log.Default(), *agentBootstrap)
		log.Printf("agent listening on %s (UDP/TCP) -> %s", *agentListen, *agentServer)
		if err := runAgent(*agentListen, a); err != nil {
			log.Fatalf("agent: %v", err)
		}
	}

	store, err := OpenStore(*dataPath)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	adminPW := *adminPassword
	if adminPW == "" && *adminPasswordFile != "" {
		b, err := os.ReadFile(*adminPasswordFile)
		if err != nil {
			log.Fatalf("read admin password file: %v", err)
		}
		adminPW = strings.TrimSpace(string(b))
	}
	users := store.UsersView()
	hasAdmin := false
	for _, u := range users {
		if u.Role == RoleAdmin && u.Active {
			hasAdmin = true
			break
		}
	}
	if !hasAdmin {
		pw := adminPW
		if pw == "" && store.data.AdminHash == "" {
			pw = randomPassword(18)
			fmt.Printf("ADMIN PASSWORD: %s\n", pw)
			fmt.Println("(change it after first login; it is not stored in plaintext)")
		}
		if err := store.EnsureAdmin(pw); err != nil {
			log.Fatalf("ensure admin: %v", err)
		}
	} else if adminPW != "" {
		fmt.Println("note: an active admin exists; admin password flags were ignored")
	}

	upstreams := make([]string, 0, 4)
	for _, s := range strings.Split(*upstreamsCSV, ",") {
		if s = strings.TrimSpace(s); s != "" {
			upstreams = append(upstreams, s)
		}
	}
	if len(upstreams) == 0 {
		log.Fatal("at least one upstream is required")
	}

	doh := NewDohServer(store, upstreams)
	api := newAPI(store)
	if nets, err := parseTrustedProxies(*trustedProxiesCSV); err != nil {
		log.Fatalf("invalid -trusted-proxy: %v", err)
	} else if nets != nil {
		api.trustedProxies = nets
	}

	mux := http.NewServeMux()
	mux.Handle("/dns-query", doh)
	mux.Handle("/", api.routes())

	srv := &http.Server{
		Addr:              *listen,
		Handler:           requestSecurity(requestLogger(mux)),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		if *certFile != "" || *keyFile != "" {
			if *certFile == "" || *keyFile == "" {
				log.Fatal("both -cert and -key are required for TLS")
			}
			log.Printf("panel/HTTPS on https://%s", *listen)
			if err := srv.ListenAndServeTLS(*certFile, *keyFile); err != nil && err != http.ErrServerClosed {
				log.Fatalf("server: %v", err)
			}
			return
		}
		log.Printf("panel on http://%s (use -cert/-key or a reverse proxy for HTTPS)", *listen)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server: %v", err)
		}
	}()

	if *agentServer != "" || *agentToken != "" {
		if *agentServer == "" || *agentToken == "" {
			log.Fatal("agent mode needs both -agent-server and -agent-token")
		}
		a := NewAgentWithBootstrap(*agentServer, *agentToken, *agentInsecure, log.Default(), *agentBootstrap)
		go func() {
			log.Printf("agent listening on %s (UDP/TCP) -> %s", *agentListen, *agentServer)
			if err := runAgent(*agentListen, a); err != nil {
				log.Printf("agent stopped: %v", err)
			}
		}()
	} else if *agentListen != "127.0.0.1:53" {
		log.Print("note: no agent configured; system devices must use the DoH endpoint with a token")
	}

	select {}
}

func runAgent(addr string, a *Agent) error {
	udp := &dns.Server{Addr: addr, Net: "udp", Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		a.ServeDNSMode(w, r, true)
	})}
	tcp := &dns.Server{Addr: addr, Net: "tcp", Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		a.ServeDNSMode(w, r, false)
	})}
	errCh := make(chan error, 2)
	go func() {
		if err := udp.ListenAndServe(); err != nil {
			errCh <- fmt.Errorf("udp: %w", err)
		}
	}()
	go func() {
		if err := tcp.ListenAndServe(); err != nil {
			errCh <- fmt.Errorf("tcp: %w", err)
		}
	}()
	return <-errCh
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func requestLogger(next http.Handler) http.Handler {
	var mu sync.Mutex
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		mu.Lock()
		log.Printf("%s %s %d %s", r.Method, r.URL.Path, rec.status, time.Since(start).Round(time.Millisecond))
		mu.Unlock()
	})
}

func requestSecurity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'")
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/dns-query" {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}
