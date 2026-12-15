package main

import (
	"context"
	"crypto/tls"
	"log"
	"net/http"
	"path/filepath"

	"github.com/caddyserver/certmagic"
)

// startACME obtains/renews a certificate for domain using HTTP-01 and returns
// a tls.Config with GetCertificate wired to certmagic. The caller must serve
// the returned config on the TLS port and also serve issuer.HTTPChallengeHandler
// on port 80 (startACME starts that listener internally).
func startACME(domain, email, httpListen, tlsListen string, handler http.Handler, caDir string) (*tls.Config, error) {
	if domain == "" {
		return nil, nil
	}
	cache := certmagic.NewCache(certmagic.CacheOptions{})
	issuer := certmagic.NewACMEIssuer(nil, certmagic.ACMEIssuer{
		Email:                   email,
		Agreed:                  true,
		DisableTLSALPNChallenge: true,
	})
	cm := certmagic.New(cache, certmagic.Config{
		Issuers: []certmagic.Issuer{issuer},
		Storage: &certmagic.FileStorage{Path: filepath.Join(caDir, "acme")},
	})

	go func() {
		if err := cm.ManageSync(context.Background(), []string{domain}); err != nil {
			log.Printf("ACME manage %s: %v", domain, err)
		}
	}()

	challenge := issuer.HTTPChallengeHandler(http.NotFoundHandler())
	go func() {
		log.Printf("ACME HTTP-01 challenge on %s", httpListen)
		if err := (&http.Server{Addr: httpListen, Handler: challenge}).ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("ACME HTTP challenge server: %v", err)
		}
	}()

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
