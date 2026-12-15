package main

import (
	"io"
	"log"
	"net"
	"strconv"
	"sync"
)

// L4Relay listens on each enabled L4 rule's L4Port and relays TCP/UDP to the
// rule destination. DNS returns the exit IP, so clients use exitIP:l4_port.
// One rule owns one (protocol, port); do not share a port between L4 rules.
type RuleLister interface {
	L4RulesView() []Rule
}

type L4Relay struct {
	source RuleLister

	mu       sync.Mutex
	tcp      map[string]net.Listener
	udp      map[string]*net.UDPConn
	udpFlows map[string]map[string]*udpFlow
}

type udpFlow struct {
	conn   *net.UDPConn
	out    *net.UDPConn
	client *net.UDPAddr
}

func NewL4Relay(source RuleLister) *L4Relay {
	return &L4Relay{
		source:   source,
		tcp:      map[string]net.Listener{},
		udp:      map[string]*net.UDPConn{},
		udpFlows: map[string]map[string]*udpFlow{},
	}
}

func l4Key(protocol string, port int) string { return protocol + ":" + strconv.Itoa(port) }

// Reconcile starts listeners for enabled L4 rules and closes removed ones.
func (r *L4Relay) Reconcile() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	rules := r.source.L4RulesView()
	desired := map[string]Rule{}
	for _, rule := range rules {
		if !rule.Enabled || rule.ExitNodeID == "" || rule.L4Port == 0 {
			continue
		}
		key := l4Key(rule.L4Protocol, rule.L4Port)
		if _, exists := desired[key]; exists {
			log.Printf("l4: duplicate %s port %d; skipping %s", rule.L4Protocol, rule.L4Port, rule.ID)
			continue
		}
		desired[key] = rule
	}

	for key, listener := range r.tcp {
		if _, ok := desired[key]; !ok {
			_ = listener.Close()
			delete(r.tcp, key)
		}
	}
	for key, conn := range r.udp {
		if _, ok := desired[key]; !ok {
			_ = conn.Close()
			delete(r.udp, key)
		}
	}

	for key, rule := range desired {
		if _, ok := r.tcp[key]; ok && rule.L4Protocol == "tcp" {
			continue
		}
		if _, ok := r.udp[key]; ok && rule.L4Protocol == "udp" {
			continue
		}
		dest := rule.L4Destination
		if rule.L4Protocol == "tcp" {
			ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4zero, Port: rule.L4Port})
			if err != nil {
				log.Printf("l4 tcp listen %d: %v", rule.L4Port, err)
				continue
			}
			r.tcp[key] = ln
			go func(rule Rule) {
				for {
					conn, err := ln.AcceptTCP()
					if err != nil {
						return
					}
					go handleL4TCP(conn, rule, dest)
				}
			}(rule)
		} else {
			pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: rule.L4Port})
			if err != nil {
				log.Printf("l4 udp listen %d: %v", rule.L4Port, err)
				continue
			}
			r.udp[key] = pc
			r.udpFlows[key] = map[string]*udpFlow{}
			go func(rule Rule, pc *net.UDPConn) {
				buf := make([]byte, 65535)
				for {
					n, client, err := pc.ReadFromUDP(buf)
					if err != nil {
						return
					}
					ckey := client.String()
					flows := r.udpFlows[key]
					flow := flows[ckey]
					if flow == nil {
						upstream, err := net.DialUDP("udp", nil, mustUDPAddr(dest))
						if err != nil {
							log.Printf("l4 udp dial %s: %v", dest, err)
							continue
						}
						reply, err := net.DialUDP("udp", nil, client)
						if err != nil {
							_ = upstream.Close()
							continue
						}
						flow = &udpFlow{conn: upstream, out: reply, client: client}
						flows[ckey] = flow
						go readUDPFlow(flow)
					}
					if _, err := flow.conn.Write(buf[:n]); err != nil {
						log.Printf("l4 udp write: %v", err)
					}
				}
			}(rule, pc)
		}
	}
}

func readUDPFlow(flow *udpFlow) {
	buf := make([]byte, 65535)
	for {
		n, err := flow.conn.Read(buf)
		if err != nil {
			flow.conn.Close()
			flow.out.Close()
			return
		}
		if _, err := flow.out.Write(buf[:n]); err != nil {
			log.Printf("l4 udp reply write: %v", err)
			flow.conn.Close()
			flow.out.Close()
			return
		}
	}
}

func handleL4TCP(client net.Conn, rule Rule, dest string) {
	defer client.Close()
	upstream, err := net.Dial("tcp", dest)
	if err != nil {
		log.Printf("l4 tcp dial %s: %v", dest, err)
		return
	}
	defer upstream.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, client); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, upstream); done <- struct{}{} }()
	<-done
}

func mustUDPAddr(addr string) *net.UDPAddr {
	u, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return &net.UDPAddr{IP: net.IPv4zero, Port: 0}
	}
	return u
}

var l4Relay *L4Relay

func syncL4() {
	if l4Relay != nil {
		l4Relay.Reconcile()
	}
}

func (r *L4Relay) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, l := range r.tcp {
		_ = l.Close()
	}
	for _, c := range r.udp {
		_ = c.Close()
	}
	r.tcp = map[string]net.Listener{}
	r.udp = map[string]*net.UDPConn{}
	r.udpFlows = map[string]map[string]*udpFlow{}
}
