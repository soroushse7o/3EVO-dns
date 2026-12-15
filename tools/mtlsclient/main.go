package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

func main() {
	proto := flag.String("proto", "dot", "dot or doq")
	addr := flag.String("addr", "127.0.0.1:853", "server address")
	caFile := flag.String("ca", "ca.crt", "CA certificate PEM")
	certFile := flag.String("cert", "client.crt", "client certificate PEM")
	keyFile := flag.String("key", "client.key", "client key PEM")
	serverName := flag.String("servername", "localhost", "TLS server name")
	name := flag.String("name", "example.com", "query name")
	qtype := flag.String("type", "A", "query type")
	flag.Parse()

	caPEM, err := os.ReadFile(*caFile)
	if err != nil {
		panic(err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(caPEM) {
		panic("bad CA")
	}
	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		panic(err)
	}
	cfg := &tls.Config{
		RootCAs:      pool,
		Certificates: []tls.Certificate{cert},
		ServerName:   *serverName,
		NextProtos:   []string{"doq"},
	}
	msg := new(dns.Msg)
	qid, ok := dns.StringToType[*qtype]
	if !ok {
		panic(fmt.Sprintf("unknown qtype %s", *qtype))
	}
	msg.SetQuestion(dns.Fqdn(*name), qid)
	msg.RecursionDesired = true

	if *proto == "dot" {
		cfg.NextProtos = nil
		conn, err := tls.Dial("tcp", *addr, cfg)
		if err != nil {
			panic(err)
		}
		defer conn.Close()
		body, err := msg.Pack()
		if err != nil {
			panic(err)
		}
		var l [2]byte
		l[0], l[1] = byte(len(body)>>8), byte(len(body))
		if _, err := conn.Write(l[:]); err != nil {
			panic(err)
		}
		if _, err := conn.Write(body); err != nil {
			panic(err)
		}
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			panic(err)
		}
		out := make([]byte, int(l[0])<<8|int(l[1]))
		if _, err := io.ReadFull(conn, out); err != nil {
			panic(err)
		}
		var resp dns.Msg
		if err := resp.Unpack(out); err != nil {
			panic(err)
		}
		fmt.Printf("DOT rcode=%d answers=%d\n", resp.Rcode, len(resp.Answer))
		for _, a := range resp.Answer {
			fmt.Printf("  %s\n", a.String())
		}
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, *addr, cfg, &quic.Config{MaxIdleTimeout: 8 * time.Second})
	if err != nil {
		panic(err)
	}
	defer conn.CloseWithError(0, "done")
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		panic(err)
	}
	defer stream.Close()
	body, _ := msg.Pack()
	var l [2]byte
	l[0], l[1] = byte(len(body)>>8), byte(len(body))
	if _, err := stream.Write(l[:]); err != nil {
		panic(err)
	}
	if _, err := stream.Write(body); err != nil {
		panic(err)
	}
	if _, err := io.ReadFull(stream, l[:]); err != nil {
		panic(err)
	}
	out := make([]byte, int(l[0])<<8|int(l[1]))
	if _, err := io.ReadFull(stream, out); err != nil {
		panic(err)
	}
	var resp dns.Msg
	if err := resp.Unpack(out); err != nil {
		panic(err)
	}
	fmt.Printf("DOQ rcode=%d answers=%d\n", resp.Rcode, len(resp.Answer))
	for _, a := range resp.Answer {
		fmt.Printf("  %s\n", a.String())
	}
}
