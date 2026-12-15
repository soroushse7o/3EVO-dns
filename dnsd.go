package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type DohServer struct {
	store      *Store
	upstreams  []string
	udpClient  *dns.Client
	tcpClient  *dns.Client
	httpClient *http.Client
}

func NewDohServer(store *Store, upstreams []string) *DohServer {
	return &DohServer{
		store:      store,
		upstreams:  upstreams,
		udpClient:  &dns.Client{Net: "udp", Timeout: 3 * time.Second},
		tcpClient:  &dns.Client{Net: "tcp", Timeout: 3 * time.Second},
		httpClient: &http.Client{Timeout: 6 * time.Second},
	}
}

func decodeDNSParam(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

func deviceToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); h != "" {
		const prefix = "Bearer "
		if strings.HasPrefix(h, prefix) {
			return strings.TrimSpace(h[len(prefix):])
		}
	}
	return strings.TrimSpace(r.Header.Get("X-Device-Token"))
}

// deviceFromRequest accepts either a Bearer token or HTTP Basic auth.
// Basic is useful for iOS clients (for example AdGuard for iOS) that cannot
// send a custom Authorization header scheme but can send user/password.
func deviceFromRequest(r *http.Request, store *Store) (Device, bool) {
	if tok := deviceToken(r); tok != "" {
		if d, ok := store.DeviceByToken(tok); ok {
			return d, true
		}
	}
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Basic ") {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[len("Basic "):]))
		if err == nil {
			username, password, ok := strings.Cut(string(raw), ":")
			if ok {
				if d, ok := store.DeviceByBasic(username, password); ok {
					return d, true
				}
			}
		}
	}
	return Device{}, false
}

func (s *DohServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		w.Header().Set("Allow", "POST, GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var msg dns.Msg
	if r.Method == http.MethodPost {
		body, err := io.ReadAll(io.LimitReader(r.Body, 32<<10))
		if err != nil {
			http.Error(w, "cannot read body", http.StatusBadRequest)
			return
		}
		if err := msg.Unpack(body); err != nil {
			http.Error(w, "invalid DNS message", http.StatusBadRequest)
			return
		}
	} else {
		raw := r.URL.Query().Get("dns")
		if raw == "" {
			http.Error(w, "missing dns parameter", http.StatusBadRequest)
			return
		}
		rawBody, err := decodeDNSParam(raw)
		if err != nil {
			http.Error(w, "invalid dns parameter", http.StatusBadRequest)
			return
		}
		if err := msg.Unpack(rawBody); err != nil {
			http.Error(w, "invalid DNS message", http.StatusBadRequest)
			return
		}
	}

	device, ok := deviceFromRequest(r, s.store)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="device-dns"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !device.Enabled {
		http.Error(w, "device disabled", http.StatusForbidden)
		return
	}
	if len(msg.Question) != 1 {
		http.Error(w, "exactly one question is required", http.StatusBadRequest)
		return
	}

	resp := s.answerWithRemote(&msg, device, hostFromRemote(r.RemoteAddr))
	w.Header().Set("Content-Type", "application/dns-message")
	w.WriteHeader(http.StatusOK)
	buf, err := resp.Pack()
	if err != nil {
		http.Error(w, "cannot pack response", http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(buf)
}

func (s *DohServer) answer(msg *dns.Msg, device Device) *dns.Msg {
	return s.answerWithRemote(msg, device, "")
}

func (s *DohServer) answerWithRemote(msg *dns.Msg, device Device, remoteIP string) *dns.Msg {
	if len(msg.Question) != 1 {
		resp := new(dns.Msg)
		resp.SetRcode(msg, dns.RcodeFormatError)
		resp.RecursionAvailable = true
		return resp
	}
	q := msg.Question[0]
	domain := strings.ToLower(strings.TrimSuffix(q.Name, "."))
	action, ruleID, rulePattern := s.store.Evaluate(domain, device.ID)
	upstream := ""
	var resp *dns.Msg
	var err error

	if action == "block" {
		resp = blockedResponse(msg)
	} else if action == "exit" {
		exit, ok := s.exitForRule(domain, ruleID)
		if !ok {
			resp = new(dns.Msg)
			resp.SetRcode(msg, dns.RcodeServerFailure)
			resp.RecursionAvailable = true
			action = "error"
		}
		if resp, upstream, err = s.resolveExit(msg, exit); err != nil {
			log.Printf("exit node failed (%s): %v; returning SERVFAIL", ruleID, err)
			resp = new(dns.Msg)
			resp.SetRcode(msg, dns.RcodeServerFailure)
			resp.RecursionAvailable = true
			action = "error"
		}
	} else if action == "l4" {
		exit, ok := s.exitForRule(domain, ruleID)
		if !ok {
			resp = new(dns.Msg)
			resp.SetRcode(msg, dns.RcodeServerFailure)
			resp.RecursionAvailable = true
			action = "error"
		}
		if resp, upstream, err = s.resolveExit(msg, exit); err != nil {
			log.Printf("l4 exit failed (%s): %v; returning SERVFAIL", ruleID, err)
			resp = new(dns.Msg)
			resp.SetRcode(msg, dns.RcodeServerFailure)
			resp.RecursionAvailable = true
			action = "error"
		}
	} else if action == "proxy" {
		if resp, upstream, err = s.resolveNode(msg, ruleID); err != nil {
			// Fall back to the normal upstreams if the node is unavailable.
			log.Printf("proxy node failed (%s): %v; falling back", ruleID, err)
			resp, upstream, err = s.resolve(msg)
			if err != nil {
				resp = new(dns.Msg)
				resp.SetRcode(msg, dns.RcodeServerFailure)
				resp.RecursionAvailable = true
				action = "error"
			}
		}
	} else {
		resp, upstream, err = s.resolve(msg)
		if err != nil {
			resp = new(dns.Msg)
			resp.SetRcode(msg, dns.RcodeServerFailure)
			resp.RecursionAvailable = true
			action = "error"
		}
	}

	if err := s.store.NoteQuery(device, domain, dns.TypeToString[q.Qtype], action, upstream, ruleID, rulePattern); err != nil {
		log.Printf("persist query log: %v", err)
	}
	return resp
}

func hostFromRemote(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

func blockedResponse(req *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetRcode(req, dns.RcodeNameError)
	m.RecursionAvailable = true
	return m
}

func (s *DohServer) exitForRule(domain, ruleID string) (ExitNode, bool) {
	if strings.HasPrefix(ruleID, "group:") {
		return s.store.GroupSelectedExit(domain)
	}
	rule, ok := s.store.RuleByID(ruleID)
	if !ok || rule.ExitNodeID == "" {
		return ExitNode{}, false
	}
	exit, ok := s.store.ExitByID(rule.ExitNodeID)
	return exit, ok
}

func (s *DohServer) resolveExit(msg *dns.Msg, exit ExitNode) (*dns.Msg, string, error) {
	if !exit.Enabled {
		return nil, "", fmt.Errorf("exit node %s is unavailable", exit.ID)
	}
	ip := net.ParseIP(exit.Address)
	if ip == nil {
		return nil, "", fmt.Errorf("exit address %q is not an IP", exit.Address)
	}
	q := msg.Question[0]
	resp := new(dns.Msg)
	resp.SetReply(msg)
	resp.Authoritative = true
	resp.RecursionAvailable = true

	add := func(rr dns.RR) {
		resp.Answer = append(resp.Answer, rr)
	}
	switch q.Qtype {
	case dns.TypeA:
		if v4 := ip.To4(); v4 != nil {
			add(&dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   v4,
			})
		}
	case dns.TypeAAAA:
		if v16 := ip.To16(); v16 != nil && ip.To4() == nil {
			add(&dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
				AAAA: v16,
			})
		}
	case dns.TypeANY:
		if v4 := ip.To4(); v4 != nil {
			add(&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: v4})
		}
		if v16 := ip.To16(); v16 != nil && ip.To4() == nil {
			add(&dns.AAAA{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: v16})
		}
	default:
		// TXT/PTR/MX etc. are not redirected by SmartDNS; use the normal upstreams.
		return s.resolve(msg)
	}
	return resp, "exit:" + exit.Name, nil
}

func (s *DohServer) resolveNode(msg *dns.Msg, ruleID string) (*dns.Msg, string, error) {
	rule, ok := s.store.RuleByID(ruleID)
	if !ok || rule.NodeID == "" {
		return nil, "", fmt.Errorf("proxy rule has no node")
	}
	node, ok := s.store.NodeByID(rule.NodeID)
	if !ok || !node.Enabled {
		return nil, "", fmt.Errorf("node %s is unavailable", rule.NodeID)
	}
	packed, err := msg.Pack()
	if err != nil {
		return nil, "", err
	}
	req, err := http.NewRequest(http.MethodPost, node.URL, bytes.NewReader(packed))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("node %s returned HTTP %d", node.Name, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, "", err
	}
	out := new(dns.Msg)
	if err := out.Unpack(body); err != nil {
		return nil, "", err
	}
	return out, "node:" + node.Name, nil
}

func (s *DohServer) resolve(msg *dns.Msg) (*dns.Msg, string, error) {
	var last error
	for _, upstream := range s.upstreams {
		if upstream == "" {
			continue
		}
		resp, _, err := s.udpClient.Exchange(msg, upstream)
		if err == nil && resp != nil {
			if !resp.Truncated {
				return resp, upstream, nil
			}
			log.Printf("upstream %s returned truncated UDP response; retrying over TCP", upstream)
			tcpResp, _, tcpErr := s.tcpClient.Exchange(msg, upstream)
			if tcpErr == nil && tcpResp != nil {
				return tcpResp, upstream, nil
			}
			if tcpErr != nil {
				last = tcpErr
			} else {
				last = errors.New("truncated response over TCP")
			}
			continue
		}
		last = err

		resp, _, err = s.tcpClient.Exchange(msg, upstream)
		if err == nil && resp != nil {
			return resp, upstream, nil
		}
		last = err
	}
	if last == nil {
		last = errors.New("no upstream configured")
	}
	return nil, "", last
}
