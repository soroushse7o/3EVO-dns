package main

import (
	"net"
	"testing"

	"github.com/miekg/dns"
)

func TestPlainDNSAllowAndRefuse(t *testing.T) {
	s, err := OpenStore(t.TempDir() + "/data.json")
	if err != nil {
		t.Fatal(err)
	}
	ex, err := s.AddExitNode("plain-exit", "192.0.2.30", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddRuleFullEx("global", "", "exit", "allowed.test", "", ex.ID, "", 0); err != nil {
		t.Fatal(err)
	}
	doh := NewDohServer(s, []string{"1.1.1.1:53"})
	allow, err := parsePlainAllowCIDRs("127.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: ln, Handler: plainHandler(doh, allow)}
	go func() { _ = srv.ActivateAndServe() }()
	defer srv.Shutdown()

	msg := new(dns.Msg)
	msg.SetQuestion("allowed.test.", dns.TypeA)
	resp, err := dns.Exchange(msg, ln.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("plain response = %v rcode %d", resp.Answer, resp.Rcode)
	}
	if a, ok := resp.Answer[0].(*dns.A); !ok || a.A.String() != "192.0.2.30" {
		t.Fatalf("plain answer = %v", resp.Answer)
	}

	deny, err := parsePlainAllowCIDRs("192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	ln2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	srv2 := &dns.Server{PacketConn: ln2, Handler: plainHandler(doh, deny)}
	go func() { _ = srv2.ActivateAndServe() }()
	defer srv2.Shutdown()
	resp2, err := dns.Exchange(msg, ln2.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	if resp2.Rcode != dns.RcodeRefused {
		t.Fatalf("denied plain query rcode = %d, want REFUSED", resp2.Rcode)
	}
}
