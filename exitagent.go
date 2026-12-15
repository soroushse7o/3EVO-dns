package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type staticRuleSource struct {
	mu    sync.RWMutex
	rules []Rule
}

func newStaticRuleSource(rules []Rule) *staticRuleSource {
	s := &staticRuleSource{rules: append([]Rule(nil), rules...)}
	return s
}

func (s *staticRuleSource) set(rules []Rule) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rules = append([]Rule(nil), rules...)
}

func (s *staticRuleSource) L4RulesView() []Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Rule, len(s.rules))
	copy(out, s.rules)
	return out
}

type agentRuntime struct {
	mu       sync.Mutex
	listen   string
	destPort int
	source   *staticRuleSource
	l4       *L4Relay
	ln       net.Listener
	lastJSON string
}

func (r *agentRuntime) apply(cfg agentConfig) {
	effective := append([]Rule(nil), cfg.Rules...)
	effective = append(effective, groupL4Rules(cfg.Groups, cfg.Exit.ID)...)
	payload, _ := json.Marshal(cfg)
	r.mu.Lock()
	defer r.mu.Unlock()
	if string(payload) == r.lastJSON && r.ln != nil {
		return
	}
	r.lastJSON = string(payload)
	if r.ln != nil {
		_ = r.ln.Close()
		r.ln = nil
	}
	if r.l4 != nil {
		r.l4.Close()
		r.l4 = nil
	}
	r.source.set(effective)
	r.l4 = NewL4Relay(r.source)
	r.l4.Reconcile()
	ln, err := net.Listen("tcp", r.listen)
	if err != nil {
		log.Printf("exit agent listen %s: %v", r.listen, err)
		return
	}
	r.ln = ln
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleExitConnRules(conn, cfg.Rules, cfg.Groups, cfg.Exit.ID, r.destPort)
		}
	}()
}

func groupL4Rules(groups []Group, exitID string) []Rule {
	var out []Rule
	for _, g := range groups {
		if !g.Enabled || g.L4Protocol == "" || g.L4Port == 0 || g.L4Destination == "" {
			continue
		}
		for _, id := range g.ExitIDs {
			if id == exitID {
				out = append(out, Rule{
					ID: "group:" + g.ID, Scope: "global", Action: "l4", Pattern: g.Pattern,
					ExitNodeID: id, L4Protocol: g.L4Protocol, L4Destination: g.L4Destination,
					L4Port: g.L4Port, Enabled: true, Priority: g.Priority, Created: g.Created, Note: "group L4",
				})
				break
			}
		}
	}
	return out
}

func handleExitConnRules(client net.Conn, rules []Rule, groups []Group, exitID string, destPort int) {
	defer client.Close()
	_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReaderSize(client, 64<<10)
	hello, sni, err := readClientHello(br)
	if err != nil || sni == "" {
		return
	}
	_, ok := selectExitIntent(sni, rules, groups, exitID)
	if !ok {
		log.Printf("exit agent: no rule for %s", sni)
		return
	}
	_ = client.SetReadDeadline(time.Time{})
	upstream, err := net.DialTimeout("tcp", net.JoinHostPort(sni, fmt.Sprint(destPort)), 5*time.Second)
	if err != nil {
		log.Printf("exit agent: dial %s: %v", sni, err)
		return
	}
	defer upstream.Close()
	if _, err := upstream.Write(hello); err != nil {
		return
	}
	go func() {
		_, _ = io.Copy(upstream, br)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	_, _ = io.Copy(client, upstream)
}

func selectExitIntent(sni string, rules []Rule, groups []Group, exitID string) (Rule, bool) {
	for _, r := range rules {
		if !r.Enabled || r.ExitNodeID != exitID || (r.Action != "exit" && r.Action != "l4") {
			continue
		}
		if patternMatches(r.Pattern, sni) {
			return r, true
		}
	}
	for _, g := range groups {
		if !g.Enabled {
			continue
		}
		matched := false
		for _, id := range g.ExitIDs {
			if id == exitID {
				matched = true
				break
			}
		}
		if matched && groupMatches(g, sni) {
			return Rule{ID: "group:" + g.ID, Action: "exit", Pattern: g.Pattern, ExitNodeID: exitID, Enabled: true}, true
		}
	}
	return Rule{}, false
}

func fetchAgentConfig(client *http.Client, panelURL string) (agentConfig, error) {
	var cfg agentConfig
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(panelURL, "/")+"/api/agent/config", nil)
	if err != nil {
		return cfg, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return cfg, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return cfg, fmt.Errorf("agent config %d: %s", resp.StatusCode, string(b))
	}
	err = json.NewDecoder(resp.Body).Decode(&cfg)
	return cfg, err
}

func heartbeatAgent(client *http.Client, panelURL, version string) error {
	body, _ := json.Marshal(map[string]string{"version": version})
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(panelURL, "/")+"/api/agent/heartbeat", strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("heartbeat %d: %s", resp.StatusCode, string(b))
	}
	return nil
}

// runExitAgent connects to the panel with mTLS, receives the rules/groups for
// its exit, runs SNI passthrough and L4 relays on its own host, and heartbeats.
func runExitAgent(panelURL, certFile, keyFile, controlListen, proxyListen string, destPort int, insecure bool) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("load agent client cert: %w", err)
	}
	cfgTLS := &tls.Config{Certificates: []tls.Certificate{cert}, InsecureSkipVerify: insecure}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: cfgTLS}}
	rt := &agentRuntime{listen: proxyListen, destPort: destPort, source: newStaticRuleSource(nil)}
	version := "devdns-exit-agent"
	log.Printf("exit agent connecting to %s (mTLS), control on %s, proxy on %s, dest port %d", panelURL, controlListen, proxyListen, destPort)
	for {
		cfg, err := fetchAgentConfig(client, panelURL)
		if err != nil {
			log.Printf("agent config: %v", err)
			time.Sleep(5 * time.Second)
			continue
		}
		rt.apply(cfg)
		if err := heartbeatAgent(client, panelURL, version); err != nil {
			log.Printf("agent heartbeat: %v", err)
		}
		select {
		case <-time.After(15 * time.Second):
		case <-context.Background().Done():
			return nil
		}
	}
}
