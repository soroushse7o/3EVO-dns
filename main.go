package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const appVersion = "1.5.0"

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
	dotListen := flag.String("dot-listen", "", "optional DoT (DNS over TLS) TCP listen address, e.g. :853")
	doqListen := flag.String("doq-listen", "", "optional DoQ (DNS over QUIC) UDP listen address, e.g. :853")
	exitListen := flag.String("exit-listen", "", "optional SNI exit proxy TCP listen address, e.g. :8443")
	exitDestPort := flag.Int("exit-dest-port", 443, "destination port used by the SNI exit proxy")
	exitAgentPanel := flag.String("exit-agent-panel", "", "optional panel HTTPS/mTLS URL for a separate exit agent (e.g. https://panel.example:9090)")
	exitAgentCert := flag.String("exit-agent-cert", "", "exit agent client certificate PEM (mTLS)")
	exitAgentKey := flag.String("exit-agent-key", "", "exit agent client private key PEM")
	exitAgentListen := flag.String("exit-agent-listen", "127.0.0.1:9090", "exit agent control listener (mTLS) on the panel")
	exitAgentDestPort := flag.Int("exit-agent-dest-port", 443, "origin port used by the exit agent SNI proxy")
	exitAgentProxyListen := flag.String("exit-agent-proxy-listen", "127.0.0.1:18443", "exit agent SNI/L4 listen address (separate from the control listener)")
	exitAgentInsecure := flag.Bool("exit-agent-insecure", false, "exit agent: skip panel TLS verification (development only)")
	plainDNSListen := flag.String("plain-dns-listen", "", "optional plain DNS UDP/TCP listen address for routers/consoles (e.g. :53)")
	plainAllowCIDRs := flag.String("plain-allow-cidrs", defaultPlainAllowCIDRs, "comma-separated CIDRs allowed to use plain DNS")
	caDir := flag.String("ca-dir", "", "directory for the device certificate CA (default: <data-dir>/ca)")
	tlsName := flag.String("tls-name", "", "extra DNS name for the generated local DoT/DoQ server certificate")
	ldapURL := flag.String("ldap-url", "", "optional LDAP/LDAPS URL, e.g. ldaps://ldap.example.com:636")
	ldapBindDN := flag.String("ldap-bind-dn", "", "optional LDAP service bind DN")
	ldapBindPassword := flag.String("ldap-bind-password", "", "optional LDAP service bind password")
	ldapUserBase := flag.String("ldap-user-base", "", "LDAP search base for users")
	ldapUsernameAttribute := flag.String("ldap-username-attribute", "uid", "LDAP attribute containing the username")
	ldapUserFilter := flag.String("ldap-user-filter", "", "extra LDAP filter appended with AND")
	acmeDomain := flag.String("acme-domain", "", "optional ACME domain for HTTPS/DoH (HTTP-01, requires port 80)")
	acmeEmail := flag.String("acme-email", "", "ACME account email")
	acmeHTTPListen := flag.String("acme-http-listen", ":80", "ACME HTTP-01 listen address")
	acmeTLSListen := flag.String("acme-tls-listen", ":443", "ACME HTTPS/DoH listen address")
	cloudflareToken := flag.String("cloudflare-token", "", "Cloudflare API token for DNS-01 ACME (or set CF_API_TOKEN)")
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

	caDirPath := *caDir
	if caDirPath == "" {
		caDirPath = filepath.Join(filepath.Dir(*dataPath), "ca")
	}
	ca, err := LoadOrCreateCA(caDirPath)
	if err != nil {
		log.Fatalf("open device CA: %v", err)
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
	if *exitListen != "" {
		go func() {
			if err := runExit(*exitListen, *exitDestPort, store); err != nil {
				log.Printf("SNI exit proxy stopped: %v", err)
			}
		}()
	}
	l4Relay = NewL4Relay(store)
	l4Relay.Reconcile()
	if *plainDNSListen != "" {
		allow, err := parsePlainAllowCIDRs(*plainAllowCIDRs)
		if err != nil {
			log.Fatalf("plain DNS allow CIDRs: %v", err)
		}
		go func() {
			if err := runPlainDNS(doh, *plainDNSListen, allow); err != nil {
				log.Printf("plain DNS listener stopped: %v", err)
			}
		}()
	}
	api := newAPIWithCA(store, ca)
	if *ldapURL != "" {
		if *ldapUserBase == "" {
			log.Fatal("-ldap-url requires -ldap-user-base")
		}
		api.ldap = &LDAPConfig{
			URL:               *ldapURL,
			BindDN:            *ldapBindDN,
			BindPassword:      *ldapBindPassword,
			UserBase:          *ldapUserBase,
			UsernameAttribute: *ldapUsernameAttribute,
			UserFilter:        *ldapUserFilter,
		}
		log.Printf("LDAP login enabled (local users must still exist in the panel)")
	}
	if nets, err := parseTrustedProxies(*trustedProxiesCSV); err != nil {
		log.Fatalf("invalid -trusted-proxy: %v", err)
	} else if nets != nil {
		api.trustedProxies = nets
	}

	mux := http.NewServeMux()
	mux.Handle("/dns-query", doh)
	mux.Handle("/", api.routes())

	var acmeTLS *tls.Config
	if *acmeDomain != "" {
		if *acmeEmail == "" {
			log.Fatal("-acme-domain requires -acme-email")
		}
		var err error
		cfToken := *cloudflareToken
		if cfToken == "" {
			cfToken = os.Getenv("CF_API_TOKEN")
		}
		acmeTLS, err = startACME(*acmeDomain, *acmeEmail, *acmeHTTPListen, *acmeTLSListen, cfToken, requestSecurity(requestLogger(mux)), caDirPath)
		if err != nil {
			log.Fatalf("ACME: %v", err)
		}
	}

	// Separate mTLS control listener for exit agents. Agents present a client
	// certificate signed by the panel CA; the panel maps its SPKI hash to an agent.
	agentServerCert := tls.Certificate{}
	if acmeTLS != nil && len(acmeTLS.Certificates) > 0 {
		agentServerCert = acmeTLS.Certificates[0]
	} else {
		cert, err := ensureServerTLS(ca, caDirPath, *certFile, *keyFile, *tlsName)
		if err != nil {
			log.Fatalf("agent server TLS: %v", err)
		}
		agentServerCert = cert
	}
	agentTLS := &tls.Config{
		Certificates: []tls.Certificate{agentServerCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    ca.Pool(),
		MinVersion:   tls.VersionTLS12,
	}
	agentMux := http.NewServeMux()
	agentMux.HandleFunc("/api/agent/config", api.handleAgentConfig)
	agentMux.HandleFunc("/api/agent/heartbeat", api.handleAgentHeartbeat)
	go func() {
		agentSrv := &http.Server{
			Addr:              *exitAgentListen,
			Handler:           requestLogger(agentMux),
			TLSConfig:         agentTLS,
			ReadHeaderTimeout: 10 * time.Second,
		}
		log.Printf("exit agent mTLS control listener on %s", *exitAgentListen)
		if err := agentSrv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			log.Printf("exit agent control listener stopped: %v", err)
		}
	}()
	if *exitAgentPanel != "" {
		if *exitAgentCert == "" || *exitAgentKey == "" {
			log.Fatal("-exit-agent-panel needs -exit-agent-cert and -exit-agent-key")
		}
		go func() {
			if err := runExitAgent(*exitAgentPanel, *exitAgentCert, *exitAgentKey, *exitAgentListen, *exitAgentProxyListen, *exitAgentDestPort, *exitAgentInsecure); err != nil {
				log.Printf("exit agent stopped: %v", err)
			}
		}()
	}

	if *dotListen != "" || *doqListen != "" {
		var dotTLS, doqTLS *tls.Config
		if acmeTLS != nil {
			dotTLS = mtlsFromBase(acmeTLS, ca, false)
			doqTLS = mtlsFromBase(acmeTLS, ca, true)
		} else {
			serverCert, err := ensureServerTLS(ca, caDirPath, *certFile, *keyFile, *tlsName)
			if err != nil {
				log.Fatalf("server TLS: %v", err)
			}
			dotTLS = mtlsServerConfig(ca, serverCert, false)
			doqTLS = mtlsServerConfig(ca, serverCert, true)
		}
		if *dotListen != "" {
			go func() {
				if err := runDOT(*dotListen, doh, dotTLS, store); err != nil {
					log.Printf("DoT stopped: %v", err)
				}
			}()
			log.Printf("DoT listening on %s (mTLS client certificates required)", *dotListen)
		}
		if *doqListen != "" {
			go func() {
				if err := runDOQ(context.Background(), *doqListen, doh, doqTLS, store); err != nil {
					log.Printf("DoQ stopped: %v", err)
				}
			}()
			log.Printf("DoQ listening on %s (mTLS client certificates required)", *doqListen)
		}
	}
	srv := &http.Server{
		Addr:              *listen,
		Handler:           requestSecurity(requestLogger(mux)),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	if acmeTLS != nil {
		go func() {
			log.Printf("panel HTTP on http://%s (ACME mode; useful for Cloudflare origin on this port)", *listen)
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("HTTP panel: %v", err)
			}
		}()
		go func() {
			log.Printf("panel/HTTPS/DoH on https://%s (ACME)", *acmeTLSListen)
			tlsSrv := &http.Server{
				Addr:              *acmeTLSListen,
				Handler:           requestSecurity(requestLogger(mux)),
				ReadHeaderTimeout: 10 * time.Second,
				ReadTimeout:       15 * time.Second,
				WriteTimeout:      30 * time.Second,
				IdleTimeout:       60 * time.Second,
				TLSConfig:         acmeTLS,
			}
			if err := tlsSrv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
				log.Fatalf("TLS server: %v", err)
			}
		}()
	} else {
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
			log.Printf("panel on http://%s (use -cert/-key, ACME, or a reverse proxy for HTTPS)", *listen)
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatalf("server: %v", err)
			}
		}()
	}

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
