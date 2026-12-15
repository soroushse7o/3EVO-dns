package main

import (
	"flag"
	"fmt"
	"time"

	"github.com/miekg/dns"
)

func main() {
	server := flag.String("server", "127.0.0.1:53", "DNS server address (host:port)")
	name := flag.String("name", "example.com", "domain to query")
	qtype := flag.String("type", "A", "record type")
	tcp := flag.Bool("tcp", false, "use TCP")
	flag.Parse()

	qtypeUint, ok := dns.StringToType[*qtype]
	if !ok {
		fmt.Printf("unknown type %q\n", *qtype)
		return
	}
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(*name), qtypeUint)
	msg.RecursionDesired = true

	net := "udp"
	if *tcp {
		net = "tcp"
	}
	client := &dns.Client{Net: net, Timeout: 5 * time.Second}
	start := time.Now()
	resp, _, err := client.Exchange(msg, *server)
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Printf("query time: %s\n", time.Since(start).Round(time.Millisecond))
	fmt.Printf("status: %d\n", resp.Rcode)
	for _, a := range resp.Answer {
		fmt.Println(a.String())
	}
	if resp.Rcode == dns.RcodeSuccess && len(resp.Answer) == 0 {
		fmt.Println("(no answers)")
	}
}
