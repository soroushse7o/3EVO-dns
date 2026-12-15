package main

import (
	"testing"

	"github.com/miekg/dns"
)

func TestTruncateUDPAnswer(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	for i := 0; i < 100; i++ {
		msg.Answer = append(msg.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   []byte{192, 0, 2, byte(i + 1)},
		})
	}
	truncateUDPAnswer(msg, 512)
	if !msg.Truncated {
		t.Fatal("expected truncated response")
	}
	if msg.Len() > 512 {
		t.Fatalf("response still too large: %d > 512", msg.Len())
	}
}
