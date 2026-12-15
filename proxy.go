package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"time"
)

// runExit starts a TLS-passthrough SNI proxy. It never terminates TLS: it reads
// the ClientHello, learns the SNI, checks that a DNS rule routes that name to
// an exit, and then relays the original bytes to SNI:443.
func runExit(addr string, destPort int, store *Store) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	log.Printf("SNI exit proxy listening on %s", addr)
	defer ln.Close()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go handleExitConn(conn, store, destPort)
	}
}

func handleExitConn(client net.Conn, store *Store, destPort int) {
	defer client.Close()
	_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReaderSize(client, 64<<10)
	hello, sni, err := readClientHello(br)
	if err != nil || sni == "" {
		return
	}
	if !store.HasExitRule(sni) {
		log.Printf("exit: no rule for %s; closing", sni)
		return
	}
	_ = client.SetReadDeadline(time.Time{})
	upstream, err := net.DialTimeout("tcp", net.JoinHostPort(sni, strconv.Itoa(destPort)), 5*time.Second)
	if err != nil {
		log.Printf("exit: dial %s: %v", sni, err)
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

// readClientHello reads one TLS record and returns the exact bytes plus SNI.
// This is deliberately small: the proxy does not parse or modify the handshake.
func readClientHello(br *bufio.Reader) ([]byte, string, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return nil, "", err
	}
	if hdr[0] != 22 {
		return nil, "", fmt.Errorf("not a TLS record")
	}
	recLen := int(hdr[3])<<8 | int(hdr[4])
	if recLen == 0 || recLen > 64<<10 {
		return nil, "", fmt.Errorf("invalid TLS record length %d", recLen)
	}
	body := make([]byte, recLen)
	if _, err := io.ReadFull(br, body); err != nil {
		return nil, "", err
	}
	record := append(hdr, body...)
	sni, err := parseClientHelloSNIPerRecord(body)
	if err != nil {
		return nil, "", err
	}
	return record, sni, nil
}

func parseClientHelloSNIPerRecord(rec []byte) (string, error) {
	if len(rec) < 4 || rec[0] != 1 {
		return "", fmt.Errorf("not a ClientHello")
	}
	hsLen := int(rec[1])<<16 | int(rec[2])<<8 | int(rec[3])
	if hsLen > len(rec)-4 {
		return "", fmt.Errorf("truncated ClientHello")
	}
	body := rec[4 : 4+hsLen]
	if len(body) < 34 {
		return "", fmt.Errorf("ClientHello too short")
	}
	pos := 34 // legacy_version + random
	if pos >= len(body) {
		return "", fmt.Errorf("truncated ClientHello")
	}
	sessionLen := int(body[pos])
	pos += 1 + sessionLen
	if pos+2 > len(body) {
		return "", fmt.Errorf("truncated ClientHello")
	}
	cipherLen := int(binary.BigEndian.Uint16(body[pos:]))
	pos += 2 + cipherLen
	if pos >= len(body) {
		return "", fmt.Errorf("truncated ClientHello")
	}
	compLen := int(body[pos])
	pos += 1 + compLen
	if pos+2 > len(body) {
		return "", fmt.Errorf("truncated ClientHello")
	}
	extEnd := pos + int(binary.BigEndian.Uint16(body[pos:]))
	pos += 2
	if extEnd > len(body) {
		return "", fmt.Errorf("truncated extensions")
	}
	for pos+4 <= extEnd {
		typ := binary.BigEndian.Uint16(body[pos : pos+2])
		elen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+elen > extEnd || elen < 0 {
			return "", fmt.Errorf("truncated extension")
		}
		if typ == 0 {
			if sni, ok := parseServerName(body[pos : pos+elen]); ok {
				return strings.ToLower(sni), nil
			}
		}
		pos += elen
	}
	return "", nil
}

func parseServerName(payload []byte) (string, bool) {
	if len(payload) < 2 {
		return "", false
	}
	listLen := int(binary.BigEndian.Uint16(payload))
	if 2+listLen > len(payload) {
		return "", false
	}
	pos := 2
	end := 2 + listLen
	for pos+3 <= end {
		nameType := payload[pos]
		nameLen := int(binary.BigEndian.Uint16(payload[pos+1 : pos+3]))
		pos += 3
		if pos+nameLen > end {
			return "", false
		}
		if nameType == 0 {
			return string(payload[pos : pos+nameLen]), true
		}
		pos += nameLen
	}
	return "", false
}
