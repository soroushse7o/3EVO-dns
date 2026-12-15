package main

import (
	"context"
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
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

func newDOTTestStore(t *testing.T, ca *CA) *Store {
	t.Helper()
	s, err := OpenStore(t.TempDir() + "/data.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AddDeviceWithPlatform("test-device", "linux"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddRule("global", "", "block", "blocked.test", "", 0); err != nil {
		t.Fatal(err)
	}
	d := s.DevicesView()[0]
	_, _, sha, _, err := ca.IssueClientCert(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetDeviceCert(d.ID, sha); err != nil {
		t.Fatal(err)
	}
	return s
}

func issueTestCerts(t *testing.T, ca *CA, deviceID string) (tls.Certificate, tls.Certificate, string) {
	t.Helper()
	serverPEM, serverKey, err := ca.IssueServerCert([]string{"localhost"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	serverCert, err := tls.X509KeyPair(serverPEM, serverKey)
	if err != nil {
		t.Fatal(err)
	}
	clientPEM, clientKey, sha, _, err := ca.IssueClientCert(deviceID)
	if err != nil {
		t.Fatal(err)
	}
	clientCert, err := tls.X509KeyPair(clientPEM, clientKey)
	if err != nil {
		t.Fatal(err)
	}
	return serverCert, clientCert, sha
}

func startDOT(t *testing.T, ca *CA, s *Store, dnsSrv *DohServer, serverCert tls.Certificate) (string, func()) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", mtlsServerConfig(ca, serverCert, false))
	if err != nil {
		t.Fatal(err)
	}
	reg := newTLSRegistry()
	var srv *dns.Server
	srv = &dns.Server{
		Listener: &authTLSListener{Listener: ln, reg: reg, store: s},
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			id, ok := reg.get(w.RemoteAddr().String())
			if !ok {
				refused(w, r)
				return
			}
			d, ok := s.DeviceByID(id)
			if !ok {
				refused(w, r)
				return
			}
			_ = w.WriteMsg(dnsSrv.answer(r, d))
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	return ln.Addr().String(), func() { _ = srv.Shutdown() }
}

func startDOQ(t *testing.T, ca *CA, s *Store, dnsSrv *DohServer, serverCert tls.Certificate) (string, context.CancelFunc, error) {
	t.Helper()
	ln, err := quic.ListenAddr("127.0.0.1:0", mtlsServerConfig(ca, serverCert, true), &quic.Config{MaxIdleTimeout: 5 * time.Second})
	if err != nil {
		return "", nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = serveQUICConns(ctx, ln, dnsSrv, s) }()
	return ln.Addr().String(), cancel, nil
}

func doTCPSend(t *testing.T, conn net.Conn, msg *dns.Msg) (*dns.Msg, error) {
	t.Helper()
	body, err := msg.Pack()
	if err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	lenBuf[0] = byte(len(body) >> 8)
	lenBuf[1] = byte(len(body))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(body); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	out := make([]byte, int(lenBuf[0])<<8|int(lenBuf[1]))
	if _, err := io.ReadFull(conn, out); err != nil {
		return nil, err
	}
	var resp dns.Msg
	if err := resp.Unpack(out); err != nil {
		return nil, err
	}
	return &resp, nil
}

func TestDOTAndDoQWithDeviceCertificate(t *testing.T) {
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := newDOTTestStore(t, ca)
	deviceID := s.DevicesView()[0].ID
	serverCert, clientCert, certSHA := issueTestCerts(t, ca, deviceID)
	if _, err := s.SetDeviceCert(deviceID, certSHA); err != nil {
		t.Fatal(err)
	}
	dnsSrv := NewDohServer(s, []string{"1.1.1.1:53"})
	addr, stopDOT := startDOT(t, ca, s, dnsSrv, serverCert)
	defer stopDOT()
	conn, err := tls.Dial("tcp", addr, &tls.Config{
		RootCAs:      ca.Pool(),
		Certificates: []tls.Certificate{clientCert},
		ServerName:   "localhost",
	})
	if err != nil {
		t.Fatalf("DOT dial: %v", err)
	}
	defer conn.Close()
	msg := new(dns.Msg)
	msg.SetQuestion("blocked.test.", dns.TypeA)
	msg.RecursionDesired = true
	resp, err := doTCPSend(t, conn, msg)
	if err != nil {
		t.Fatalf("DOT query: %v", err)
	}
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("DOT rcode = %d, want NXDOMAIN", resp.Rcode)
	}

	// DoQ
	qaddr, cancelDOQ, err := startDOQ(t, ca, s, dnsSrv, serverCert)
	if err != nil {
		t.Fatal(err)
	}
	defer cancelDOQ()
	qctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	qconn, err := quic.DialAddr(qctx, qaddr, &tls.Config{
		RootCAs:      ca.Pool(),
		Certificates: []tls.Certificate{clientCert},
		ServerName:   "localhost",
		NextProtos:   []string{"doq"},
	}, &quic.Config{})
	if err != nil {
		t.Fatalf("DoQ dial: %v", err)
	}
	defer qconn.CloseWithError(0, "done")
	stream, err := qconn.OpenStreamSync(qctx)
	if err != nil {
		t.Fatalf("DoQ stream: %v", err)
	}
	defer stream.Close()
	body, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	var lenBuf [2]byte
	lenBuf[0] = byte(len(body) >> 8)
	lenBuf[1] = byte(len(body))
	if _, err := stream.Write(lenBuf[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Write(body); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
		t.Fatalf("DoQ read length: %v", err)
	}
	rlen := int(lenBuf[0])<<8 | int(lenBuf[1])
	rb := make([]byte, rlen)
	if _, err := io.ReadFull(stream, rb); err != nil {
		t.Fatalf("DoQ read body: %v", err)
	}
	var qresp dns.Msg
	if err := qresp.Unpack(rb); err != nil {
		t.Fatalf("DoQ unpack: %v", err)
	}
	if qresp.Rcode != dns.RcodeNameError {
		t.Fatalf("DoQ rcode = %d, want NXDOMAIN", qresp.Rcode)
	}
}

func TestAuthTLSListenerSurvivesBadClientCertificate(t *testing.T) {
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := newDOTTestStore(t, ca)
	deviceID := s.DevicesView()[0].ID

	clientPEM, clientKey, sha, _, err := ca.IssueClientCert(deviceID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetDeviceCert(deviceID, sha); err != nil {
		t.Fatal(err)
	}
	clientCert, err := tls.X509KeyPair(clientPEM, clientKey)
	if err != nil {
		t.Fatal(err)
	}

	serverPEM, serverKey, err := ca.IssueServerCert([]string{"localhost"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	serverCert, err := tls.X509KeyPair(serverPEM, serverKey)
	if err != nil {
		t.Fatal(err)
	}

	badKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "bad-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &badKey.PublicKey, badKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(badKey)
	if err != nil {
		t.Fatal(err)
	}
	badCert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		t.Fatal(err)
	}

	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    ca.Pool(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsLn.Close()
	ln := &authTLSListener{Listener: tlsLn, reg: newTLSRegistry(), store: s}
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	if badConn, err := tls.Dial("tcp", tlsLn.Addr().String(), &tls.Config{
		Certificates:       []tls.Certificate{badCert},
		InsecureSkipVerify: true,
	}); err == nil {
		badConn.Close()
		t.Log("bad certificate was accepted unexpectedly")
	} else {
		t.Logf("bad certificate rejected: %v", err)
	}

	goodConn, err := tls.Dial("tcp", tlsLn.Addr().String(), &tls.Config{
		RootCAs:      ca.Pool(),
		Certificates: []tls.Certificate{clientCert},
		ServerName:   "localhost",
	})
	if err != nil {
		t.Fatalf("good connection after bad certificate: %v", err)
	}
	goodConn.Close()
	select {
	case c := <-accepted:
		c.Close()
	case <-time.After(3 * time.Second):
		t.Fatal("listener stopped accepting after a bad client certificate")
	}
}
