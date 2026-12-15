package main

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestL4RuleAndDNS(t *testing.T) {
	s, err := OpenStore(t.TempDir() + "/data.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AddDeviceWithPlatform("l4-client", "linux"); err != nil {
		t.Fatal(err)
	}
	ex, err := s.AddExitNode("l4-exit", "192.0.2.20", 0)
	if err != nil {
		t.Fatal(err)
	}
	rule, err := s.AddL4Rule("global", "", "game.test", ex.ID, "tcp", "127.0.0.1:443", 443, 0)
	if err != nil {
		t.Fatal(err)
	}
	if rule.L4Port != 443 || rule.L4Destination != "127.0.0.1:443" {
		t.Fatalf("rule = %+v", rule)
	}
	if action, _, _ := s.Evaluate("game.test", ""); action != "l4" {
		t.Fatalf("action = %s, want l4", action)
	}
	h := NewDohServer(s, []string{"1.1.1.1:53"})
	msg := new(dns.Msg)
	msg.SetQuestion("game.test.", dns.TypeA)
	resp := h.answer(msg, Device{ID: "plain", Name: "plain", Enabled: true})
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("response = %v", resp.Answer)
	}
	if a, ok := resp.Answer[0].(*dns.A); !ok || a.A.String() != "192.0.2.20" {
		t.Fatalf("answer = %v", resp.Answer)
	}
	if _, err := s.AddL4Rule("global", "", "bad.test", ex.ID, "tcp", "bad-destination", 443, 0); err == nil {
		t.Fatal("expected invalid destination error")
	}
	if _, err := s.AddL4Rule("global", "", "bad2.test", ex.ID, "tcp", "127.0.0.1:443", 0, 0); err == nil {
		t.Fatal("expected invalid port error")
	}
}

func TestL4TCPAndUDPRelay(t *testing.T) {
	s, err := OpenStore(t.TempDir() + "/data.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AddDeviceWithPlatform("l4-client", "linux"); err != nil {
		t.Fatal(err)
	}
	ex, err := s.AddExitNode("l4-exit", "127.0.0.1", 0)
	if err != nil {
		t.Fatal(err)
	}
	// TCP backend
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				_, _ = io.Copy(c, c)
				_ = c.Close()
			}(conn)
		}
	}()
	// UDP backend
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpConn.WriteToUDP(buf[:n], addr)
		}
	}()

	relay := NewL4Relay(s)
	defer relay.Close()
	if _, err := s.AddL4Rule("global", "", "tcp.test", ex.ID, "tcp", tcpLn.Addr().String(), freePort(t), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddL4Rule("global", "", "udp.test", ex.ID, "udp", udpConn.LocalAddr().String(), freePort(t), 0); err != nil {
		t.Fatal(err)
	}
	relay.Reconcile()

	// TCP echo through L4 port.
	tcpRule := mustL4Rule(t, s, "tcp.test")
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+itoa(tcpRule.L4Port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("tcp-echo")); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	reply := make([]byte, 16)
	n, err := conn.Read(reply)
	if err != nil {
		t.Fatal(err)
	}
	if string(reply[:n]) != "tcp-echo" {
		t.Fatalf("tcp reply = %q", reply[:n])
	}

	// UDP echo through L4 port.
	udpRule := mustL4Rule(t, s, "udp.test")
	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.WriteToUDP([]byte("udp-echo"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: udpRule.L4Port}); err != nil {
		t.Fatal(err)
	}
	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, _, err = client.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "udp-echo" {
		t.Fatalf("udp reply = %q", buf[:n])
	}
}

func mustL4Rule(t *testing.T, s *Store, pattern string) Rule {
	t.Helper()
	for _, r := range s.L4RulesView() {
		if r.Pattern == pattern {
			return r
		}
	}
	t.Fatalf("L4 rule %s not found", pattern)
	return Rule{}
}
