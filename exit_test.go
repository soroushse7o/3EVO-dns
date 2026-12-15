package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestExitRuleReturnsExitAddress(t *testing.T) {
	s, err := OpenStore(t.TempDir() + "/data.json")
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := s.AddDeviceWithPlatform("exit-test", "linux")
	if err != nil {
		t.Fatal(err)
	}
	ex, err := s.AddExitNode("test-exit", "192.0.2.10", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddRuleFullEx("global", "", "exit", "exit.test", "", ex.ID, "", 0); err != nil {
		t.Fatal(err)
	}
	h := NewDohServer(s, []string{"1.1.1.1:53"})

	msg := new(dns.Msg)
	msg.SetQuestion("exit.test.", dns.TypeA)
	resp := h.answer(msg, d)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %d", resp.Rcode)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("answers = %d", len(resp.Answer))
	}
	a, ok := resp.Answer[0].(*dns.A)
	if !ok || a.A.String() != "192.0.2.10" {
		t.Fatalf("answer = %v", resp.Answer)
	}

	msgAAA := new(dns.Msg)
	msgAAA.SetQuestion("exit.test.", dns.TypeAAAA)
	respAAA := h.answer(msgAAA, d)
	if respAAA.Rcode != dns.RcodeSuccess || len(respAAA.Answer) != 0 {
		t.Fatalf("AAAA should be NODATA, got %d answers / rcode %d", len(respAAA.Answer), respAAA.Rcode)
	}
}

func TestExitProxyRelaysTLS(t *testing.T) {
	serverCert, err := mustTestTLSCert(t)
	if err != nil {
		t.Fatal(err)
	}
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	backendPort := backendLn.Addr().(*net.TCPAddr).Port
	backendTLS := tls.NewListener(backendLn, &tls.Config{Certificates: []tls.Certificate{serverCert}})
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "exit-ok")
	})
	go func() { _ = http.Serve(backendTLS, mux) }()
	defer backendLn.Close()

	s, err := OpenStore(t.TempDir() + "/data.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AddDeviceWithPlatform("exit-client", "linux"); err != nil {
		t.Fatal(err)
	}
	ex, err := s.AddExitNode("test-exit", "127.0.0.1", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddRuleFullEx("global", "", "exit", "localhost", "", ex.ID, "", 0); err != nil {
		t.Fatal(err)
	}

	exitPort := freePort(t)
	go func() { _ = runExit("127.0.0.1:"+itoa(exitPort), backendPort, s) }()
	waitForTCP(t, "127.0.0.1:"+itoa(exitPort))

	conn, err := tls.Dial("tcp", "127.0.0.1:"+itoa(exitPort), &tls.Config{
		ServerName:         "localhost",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "GET", Host: "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "exit-ok" {
		t.Fatalf("got %d %q", resp.StatusCode, body)
	}
}

func mustTestTLSCert(t *testing.T) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "exit.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return tls.X509KeyPair(certPEM, keyPEM)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func waitForTCP(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("port %s did not open", addr)
}
