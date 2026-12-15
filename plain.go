package main

import (
	"fmt"
	"net"
	"strings"

	"github.com/miekg/dns"
)

const defaultPlainAllowCIDRs = "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"

// runPlainDNS starts an unauthenticated DNS listener for routers/consoles. It is
// source-IP restricted by default to loopback/private ranges; expose it only on
// a trusted LAN/VPN and allow public client CIDRs explicitly if needed.
func runPlainDNS(doh *DohServer, addr string, allow []*net.IPNet) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		_ = pc.Close()
		return err
	}
	udp := &dns.Server{PacketConn: pc, Handler: plainHandler(doh, allow)}
	tcp := &dns.Server{Listener: ln, Handler: plainHandler(doh, allow)}
	errCh := make(chan error, 2)
	go func() { errCh <- udp.ActivateAndServe() }()
	go func() { errCh <- tcp.ActivateAndServe() }()
	select {
	case err := <-errCh:
		_ = udp.Shutdown()
		_ = tcp.Shutdown()
		return err
	case <-make(chan struct{}):
		return nil
	}
}

func plainHandler(doh *DohServer, allow []*net.IPNet) dns.HandlerFunc {
	return func(w dns.ResponseWriter, req *dns.Msg) {
		remote, ok := remoteAddrIP(w.RemoteAddr())
		if !ok || !ipAllowed(remote, allow) {
			m := new(dns.Msg)
			m.SetRcode(req, dns.RcodeRefused)
			m.RecursionAvailable = true
			_ = w.WriteMsg(m)
			return
		}
		device := Device{
			ID:       "plain-" + remote.String(),
			Name:     "plain " + remote.String(),
			Platform: "other",
			Enabled:  true,
		}
		resp := doh.answerWithRemote(req, device, remote.String())
		_ = w.WriteMsg(resp)
	}
}

func remoteAddrIP(addr net.Addr) (net.IP, bool) {
	switch a := addr.(type) {
	case *net.UDPAddr:
		return a.IP, a.IP != nil
	case *net.TCPAddr:
		return a.IP, a.IP != nil
	default:
		return nil, false
	}
}

func ipAllowed(ip net.IP, allow []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	for _, n := range allow {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func parsePlainAllowCIDRs(value string) ([]*net.IPNet, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, fmt.Errorf("plain DNS allow CIDRs are empty")
	}
	parts := strings.Split(value, ",")
	out := make([]*net.IPNet, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		_, n, err := net.ParseCIDR(part)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", part, err)
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("plain DNS allow CIDRs are empty")
	}
	return out, nil
}
