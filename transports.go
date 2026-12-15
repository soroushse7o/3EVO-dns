package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

type tlsRegistry struct {
	mu  sync.Mutex
	ids map[string]string
}

func newTLSRegistry() *tlsRegistry {
	return &tlsRegistry{ids: map[string]string{}}
}

func (r *tlsRegistry) set(key, deviceID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ids[key] = deviceID
}

func (r *tlsRegistry) get(key string) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id, ok := r.ids[key]
	return id, ok
}

func (r *tlsRegistry) delete(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.ids, key)
}

type trackedConn struct {
	net.Conn
	reg *tlsRegistry
	key string
}

func (c *trackedConn) Close() error {
	c.reg.delete(c.key)
	return c.Conn.Close()
}

type authTLSListener struct {
	net.Listener
	reg   *tlsRegistry
	store *Store
}

func (l *authTLSListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		tcp, ok := c.(*tls.Conn)
		if !ok {
			c.Close()
			continue
		}
		if !tcp.ConnectionState().HandshakeComplete {
			if err := tcp.HandshakeContext(context.Background()); err != nil {
				// A missing/invalid client certificate must not take down
				// the whole DoT listener; close this connection and keep accepting.
				tcp.Close()
				continue
			}
		}
		id := deviceIDFromCertificates(l.store, tcp.ConnectionState().PeerCertificates)
		if id == "" {
			tcp.Close()
			continue
		}
		key := tcp.RemoteAddr().String()
		l.reg.set(key, id)
		return &trackedConn{Conn: tcp, reg: l.reg, key: key}, nil
	}
}

func deviceIDFromCertificates(store *Store, certs []*x509.Certificate) string {
	if len(certs) == 0 {
		return ""
	}
	sum := sha256.Sum256(certs[0].RawSubjectPublicKeyInfo)
	d, ok := store.DeviceByCertSHA(hex.EncodeToString(sum[:]))
	if !ok {
		return ""
	}
	return d.ID
}

func mtlsServerConfig(ca *CA, cert tls.Certificate, doq bool) *tls.Config {
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    ca.Pool(),
		MinVersion:   tls.VersionTLS12,
	}
	if doq {
		cfg.NextProtos = []string{"doq"}
	}
	return cfg
}

func runDOT(addr string, s *DohServer, tlsConf *tls.Config, store *Store) error {
	ln, err := tls.Listen("tcp", addr, tlsConf)
	if err != nil {
		return err
	}
	reg := newTLSRegistry()
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		id, ok := reg.get(w.RemoteAddr().String())
		if !ok {
			refused(w, r)
			return
		}
		d, ok := store.DeviceByID(id)
		if !ok {
			refused(w, r)
			return
		}
		resp := s.answer(r, d)
		if err := w.WriteMsg(resp); err != nil {
			log.Printf("DoT write: %v", err)
		}
	})
	srv := &dns.Server{
		Listener:     &authTLSListener{Listener: ln, reg: reg, store: store},
		Handler:      handler,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	}
	return srv.ActivateAndServe()
}

func refused(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetRcode(r, dns.RcodeServerFailure)
	m.RecursionAvailable = true
	_ = w.WriteMsg(m)
}

func runDOQ(ctx context.Context, addr string, s *DohServer, tlsConf *tls.Config, store *Store) error {
	ln, err := quic.ListenAddr(addr, tlsConf, &quic.Config{MaxIdleTimeout: 30_000_000_000})
	if err != nil {
		return err
	}
	defer ln.Close()
	return serveQUICConns(ctx, ln, s, store)
}

func serveQUICConns(ctx context.Context, ln *quic.Listener, s *DohServer, store *Store) error {
	for {
		conn, err := ln.Accept(ctx)
		if err != nil {
			return err
		}
		go serveDoQConn(ctx, conn, s, store)
	}
}

func serveDoQConn(ctx context.Context, conn *quic.Conn, s *DohServer, store *Store) {
	defer conn.CloseWithError(0, "bye")
	id := deviceIDFromCertificates(store, conn.ConnectionState().TLS.PeerCertificates)
	if id == "" {
		conn.CloseWithError(20, "unauthenticated")
		return
	}
	d, ok := store.DeviceByID(id)
	if !ok {
		conn.CloseWithError(20, "unknown device")
		return
	}
	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		go func(stream *quic.Stream) {
			defer stream.Close()
			var lenBuf [2]byte
			if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
				return
			}
			size := int(binary.BigEndian.Uint16(lenBuf[:]))
			if size <= 0 || size > 65535 {
				return
			}
			body := make([]byte, size)
			if _, err := io.ReadFull(stream, body); err != nil {
				return
			}
			var req dns.Msg
			if err := req.Unpack(body); err != nil {
				return
			}
			resp := s.answer(&req, d)
			out, err := resp.Pack()
			if err != nil || len(out) > 65535 {
				fail := new(dns.Msg)
				fail.SetRcode(&req, dns.RcodeServerFailure)
				out, _ = fail.Pack()
			}
			var respLen [2]byte
			binary.BigEndian.PutUint16(respLen[:], uint16(len(out)))
			_, _ = stream.Write(respLen[:])
			_, _ = stream.Write(out)
		}(stream)
	}
}

func loadTLSCertificate(certFile, keyFile string) (tls.Certificate, error) {
	if certFile == "" || keyFile == "" {
		return tls.Certificate{}, fmt.Errorf("both -cert and -key are required")
	}
	return tls.LoadX509KeyPair(certFile, keyFile)
}
