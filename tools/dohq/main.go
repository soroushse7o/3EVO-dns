package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/miekg/dns"
)

func main() {
	server := flag.String("server", "http://127.0.0.1:8080/dns-query", "DoH endpoint")
	token := flag.String("token", "", "device bearer token")
	user := flag.String("user", "", "HTTP Basic username (device ID), optional")
	pass := flag.String("pass", "", "HTTP Basic password (device token), optional")
	name := flag.String("name", "example.com", "domain to query")
	qtype := flag.String("type", "A", "record type (A, AAAA, TXT, ...)")
	flag.Parse()

	qtypeUint, ok := dns.StringToType[*qtype]
	if !ok {
		fmt.Printf("unknown type %q\n", *qtype)
		return
	}
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(*name), qtypeUint)
	msg.RecursionDesired = true
	packed, err := msg.Pack()
	if err != nil {
		panic(err)
	}
	req, err := http.NewRequest(http.MethodPost, *server, bytes.NewReader(packed))
	if err != nil {
		panic(err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	if *user != "" {
		req.SetBasicAuth(*user, *pass)
	} else if *token != "" {
		req.Header.Set("Authorization", "Bearer "+*token)
	}
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Println("request error:", err)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		fmt.Printf("HTTP %d: %s\n", resp.StatusCode, string(body))
		return
	}
	var out dns.Msg
	if err := out.Unpack(body); err != nil {
		fmt.Println("unpack error:", err)
		return
	}
	fmt.Printf("status: %d\n", out.Rcode)
	for _, a := range out.Answer {
		fmt.Printf("%s\n", a.String())
	}
	if out.Rcode == dns.RcodeSuccess && len(out.Answer) == 0 {
		fmt.Println("(no answers)")
	}
}
