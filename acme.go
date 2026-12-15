package main

import (
	"context"
	"crypto/tls"
	"log"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/cloudflare"
)

var (
	acmeMu      sync.RWMutex
	acmeConfig  *certmagic.Config
	acmeDomains []string
)

// startACME obtains/renews a certificate for domain. When cloudflareToken is
// non-empty it uses Cloudflare DNS-01; otherwise it uses HTTP-01. It returns a
// tls.Config with GetCertificate wired to certmagic.
func startACME(domain, email, httpListen, tlsListen, cloudflareToken string, handler http.Handler, caDir string) (*tls.Config, error) {
	domains := make([]string, 0, 4)
	for _, d := range strings.Split(domain, ",") {
		d = strings.TrimSpace(d)
		if d != "" {
			domains = append(domains, d)
		}
	}
	if len(domains) == 0 {
		return nil, nil
	}
	cfg := &certmagic.Config{
		Storage:      &certmagic.FileStorage{Path: filepath.Join(caDir, "acme")},
		IssuerPolicy: certmagic.UseFirstIssuer,
	}
	acmeIssuer := certmagic.ACMEIssuer{
		Email:                   email,
		Agreed:                  true,
		DisableTLSALPNChallenge: true,
	}
	if cloudflareToken != "" {
		acmeIssuer.DisableHTTPChallenge = true
		acmeIssuer.DNS01Solver = &certmagic.DNS01Solver{
			DNSManager: certmagic.DNSManager{
				DNSProvider: &cloudflare.Provider{APIToken: cloudflareToken},
			},
		}
	} else {
		acmeIssuer.DNS01Solver = nil
	}
	issuer := certmagic.NewACMEIssuer(cfg, acmeIssuer)
	cfg.Issuers = []certmagic.Issuer{issuer}
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(cert certmagic.Certificate) (*certmagic.Config, error) {
			c := *cfg
			return &c, nil
		},
	})
	cm := certmagic.New(cache, *cfg)
	acmeMu.Lock()
	acmeConfig = cm
	acmeDomains = append([]string(nil), domains...)
	acmeMu.Unlock()

	go func() {
		if err := cm.ManageSync(context.Background(), domains); err != nil {
			log.Printf("ACME manage %v: %v", domains, err)
		}
	}()

	if cloudflareToken == "" {
		challenge := issuer.HTTPChallengeHandler(http.NotFoundHandler())
		go func() {
			log.Printf("ACME HTTP-01 challenge on %s", httpListen)
			if err := (&http.Server{Addr: httpListen, Handler: challenge}).ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("ACME HTTP challenge server: %v", err)
			}
		}()
	} else {
		log.Printf("ACME DNS-01 (Cloudflare) challenge enabled for %s", strings.Join(domains, ", "))
		go func() {
			log.Printf("panel HTTP on %s (DNS-01 mode; usable as a Cloudflare origin on port 80)", httpListen)
			if err := (&http.Server{Addr: httpListen, Handler: handler, ReadHeaderTimeout: 10 * time.Second}).ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("HTTP panel: %v", err)
			}
		}()
	}

	tlsCfg := cm.TLSConfig()
	log.Printf("ACME TLS config ready for %s on %s", domain, tlsListen)
	return tlsCfg, nil
}

func mtlsFromBase(base *tls.Config, ca *CA, doq bool) *tls.Config {
	cfg := base.Clone()
	if cfg == nil {
		cfg = &tls.Config{}
	}
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	cfg.ClientCAs = ca.Pool()
	if doq {
		cfg.NextProtos = append([]string{"doq"}, cfg.NextProtos...)
	}
	return cfg
}
