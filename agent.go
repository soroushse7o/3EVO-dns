package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/miekg/dns"
)

type Agent struct {
	serverURL string
	token     string
	client    *http.Client
	log       *log.Logger
}

const defaultAgentBootstrap = "1.1.1.1:53"

func NewAgent(serverURL, token string, insecure bool, logger *log.Logger) *Agent {
	return NewAgentWithBootstrap(serverURL, token, insecure, logger, defaultAgentBootstrap)
}

// NewAgentWithBootstrap resolves the DoH hostname through a bootstrap DNS
// server instead of the system resolver. That avoids a loop when the system
// resolver is this agent (the common setup after pointing DNS at port 53).
// Pass an IP:port for bootstrap; hostnames can reintroduce the loop.
func NewAgentWithBootstrap(serverURL, token string, insecure bool, logger *log.Logger, bootstrap string) *Agent {
	if bootstrap == "" {
		bootstrap = defaultAgentBootstrap
	}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(ctx, network, bootstrap)
		},
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, Resolver: resolver}
	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: insecure},
		DialContext:           dialer.DialContext,
		ResponseHeaderTimeout: 5 * time.Second,
	}
	return &Agent{
		serverURL: serverURL,
		token:     token,
		client:    &http.Client{Timeout: 8 * time.Second, Transport: transport},
		log:       logger,
	}
}

func (a *Agent) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	a.ServeDNSMode(w, r, true)
}

// ServeDNSMode selects UDP behavior so truncated answers are not silently
// rewritten on TCP. The DoH server already retries truncated UDP upstream
// responses over TCP; the agent forwards the result using the client's transport.
func (a *Agent) ServeDNSMode(w dns.ResponseWriter, r *dns.Msg, udp bool) {
	if len(r.Question) != 1 {
		resp := new(dns.Msg)
		resp.SetRcode(r, dns.RcodeFormatError)
		_ = w.WriteMsg(resp)
		return
	}
	resp, err := a.forward(r)
	if err != nil {
		a.log.Printf("forward failed: %v", err)
		resp = new(dns.Msg)
		resp.SetRcode(r, dns.RcodeServerFailure)
	}
	if udp && resp.Truncated {
		// Preserve the upstream truncation signal for UDP clients.
		resp.Truncated = true
	}
	if udp {
		limit := 512
		if edns := r.IsEdns0(); edns != nil {
			if size := edns.UDPSize(); size >= 512 {
				limit = int(size)
			}
		}
		if !resp.Truncated && resp.Len() > limit {
			truncateUDPAnswer(resp, limit)
		}
	}
	if err := w.WriteMsg(resp); err != nil {
		a.log.Printf("write failed: %v", err)
	}
}

func (a *Agent) forward(r *dns.Msg) (*dns.Msg, error) {
	packed, err := r.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, a.serverURL, bytes.NewReader(packed))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Authorization", "Bearer "+a.token)

	resp, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("doh http %d: %s", resp.StatusCode, string(b))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var out dns.Msg
	if err := out.Unpack(body); err != nil {
		return nil, err
	}
	return &out, nil
}

func truncateUDPAnswer(resp *dns.Msg, limit int) {
	for len(resp.Answer) > 0 {
		resp.Answer = resp.Answer[:len(resp.Answer)-1]
		if resp.Len() <= limit {
			resp.Truncated = true
			return
		}
	}
	resp.Truncated = true
}
