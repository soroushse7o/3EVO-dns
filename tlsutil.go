package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"
)

func ensureServerTLS(ca *CA, caDir, certFile, keyFile, tlsName string) (tls.Certificate, error) {
	if certFile != "" || keyFile != "" {
		return loadTLSCertificate(certFile, keyFile)
	}
	certPath := filepath.Join(caDir, "server.crt")
	keyPath := filepath.Join(caDir, "server.key")
	certPEM, err := os.ReadFile(certPath)
	if err == nil {
		keyPEM, err := os.ReadFile(keyPath)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("read server key: %w", err)
		}
		return tls.X509KeyPair(certPEM, keyPEM)
	}
	if !os.IsNotExist(err) {
		return tls.Certificate{}, err
	}
	hosts := []string{"localhost"}
	if tlsName != "" {
		hosts = append(hosts, tlsName)
	}
	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	certPEM, keyPEM, err := ca.IssueServerCert(hosts, ips)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		return tls.Certificate{}, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}
