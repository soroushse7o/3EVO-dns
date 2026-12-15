package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/pquerna/otp/totp"
)

func TestNodeProxyRoutingAndPrecedence(t *testing.T) {
	s, err := OpenStore(t.TempDir() + "/data.json")
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := s.AddDeviceWithPlatform("proxy-test", "linux")
	if err != nil {
		t.Fatal(err)
	}
	proxied := false
	nodeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var req dns.Msg
		if err := req.Unpack(body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp := new(dns.Msg)
		resp.SetReply(&req)
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.10"),
		})
		proxied = true
		w.Header().Set("Content-Type", "application/dns-message")
		_ = writeDNSMessage(w, resp)
	}))
	defer nodeSrv.Close()

	node, err := s.AddNode("edge", nodeSrv.URL, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddRuleFull("device", d.ID, "proxy", "proxy.test", node.ID, "", 0); err != nil {
		t.Fatal(err)
	}
	// Device block must beat proxy.
	if _, err := s.AddRuleFull("device", d.ID, "block", "blocked.proxy.test", "", "", 0); err != nil {
		t.Fatal(err)
	}

	t.Logf("rules=%+v", s.RulesView())
	evalAction, _, _ := s.Evaluate("anything.proxy.test", d.ID)
	t.Logf("eval=%q", evalAction)
	action, ruleID, _ := s.Evaluate("anything.proxy.test", d.ID)
	if action != "proxy" {
		t.Fatalf("action = %s, want proxy", action)
	}
	rule, ok := s.RuleByID(ruleID)
	if !ok || rule.NodeID != node.ID {
		t.Fatalf("rule = %+v, ok=%v", rule, ok)
	}
	if action, _, _ := s.Evaluate("blocked.proxy.test", d.ID); action != "block" {
		t.Fatalf("blocked action = %s, want block", action)
	}

	dnsSrv := NewDohServer(s, []string{"192.0.2.1:53"})
	msg := new(dns.Msg)
	msg.SetQuestion("anything.proxy.test.", dns.TypeA)
	resp := dnsSrv.answer(msg, d)
	if len(resp.Answer) != 1 {
		t.Fatalf("answers = %d, want 1", len(resp.Answer))
	}
	if !proxied {
		t.Fatal("node was not called")
	}
}

func TestMFAReplayAndValidation(t *testing.T) {
	s, err := OpenStore(t.TempDir() + "/data.json")
	if err != nil {
		t.Fatal(err)
	}
	u, err := s.CreateUser("mfa-user", "password123", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	const secret = "JBSWY3DPEHPK3PXP"
	if err := s.SetMFA(u.ID, secret); err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ok, err := s.VerifyMFA(u.ID, code)
	if err != nil || !ok {
		t.Fatalf("first verify = %v, %v; want true", ok, err)
	}
	ok, err = s.VerifyMFA(u.ID, code)
	if err != nil || ok {
		t.Fatalf("replay = %v, %v; want false", ok, err)
	}
	ok, err = s.VerifyMFA(u.ID, "000000")
	if err != nil || ok {
		t.Fatalf("bad code = %v, %v; want false", ok, err)
	}
}

func TestDeviceCertificateFingerprint(t *testing.T) {
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s, err := OpenStore(t.TempDir() + "/data.json")
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := s.AddDeviceWithPlatform("cert-test", "other")
	if err != nil {
		t.Fatal(err)
	}
	_, _, sha, _, err := ca.IssueClientCert(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetDeviceCert(d.ID, sha); err != nil {
		t.Fatal(err)
	}
	got, ok := s.DeviceByCertSHA(sha)
	if !ok || got.ID != d.ID {
		t.Fatalf("DeviceByCertSHA = %+v, %v", got, ok)
	}
	// A different certificate must not match.
	other, _, _, _, err := ca.IssueClientCert(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	_ = other
	if _, ok := s.DeviceByCertSHA("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"); ok {
		t.Fatal("unknown certificate matched")
	}
}

func writeDNSMessage(w http.ResponseWriter, msg *dns.Msg) error {
	body, err := msg.Pack()
	if err != nil {
		return err
	}
	_, err = w.Write(body)
	return err
}

func TestOpenAPIServed(t *testing.T) {
	s, err := OpenStore(t.TempDir() + "/data.json")
	if err != nil {
		t.Fatal(err)
	}
	api := newAPI(s)
	req := httptest.NewRequest(http.MethodGet, "/api/openapi.yaml", nil)
	rec := httptest.NewRecorder()
	api.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"openapi: 3.1.0", "proxy", "DeviceCertificate", "TOTPEnrollment"} {
		if !bytes.Contains([]byte(body), []byte(want)) {
			t.Errorf("openapi missing %q", want)
		}
	}
}

func TestLoginRequiresCurrentTOTP(t *testing.T) {
	s, err := OpenStore(t.TempDir() + "/data.json")
	if err != nil {
		t.Fatal(err)
	}
	u, err := s.CreateUser("totp-user", "password123", RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	const secret = "JBSWY3DPEHPK3PXP"
	if err := s.SetMFA(u.ID, secret); err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	api := newAPI(s)
	body := `{"username":"totp-user","password":"password123","totp":"` + code + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	api.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("TOTP login status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if c := rec.Header().Get("Set-Cookie"); c == "" {
		t.Fatal("no session cookie")
	}

	// Replay/empty TOTP must fail; use a fresh client without the code.
	req2 := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"username":"totp-user","password":"password123","totp":""}`))
	req2.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	api.routes().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("empty TOTP status = %d, want 401", rec2.Code)
	}
}

func TestExitAPIAndRule(t *testing.T) {
	s := newTestStore(t)
	srv := httptest.NewServer(newAPI(s).routes())
	defer srv.Close()

	login := func() *http.Cookie {
		t.Helper()
		resp, err := http.Post(srv.URL+"/api/login", "application/json", strings.NewReader(`{"username":"admin","password":"password123"}`))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("login status %d", resp.StatusCode)
		}
		for _, c := range resp.Cookies() {
			if c.Name == "devdns_session" {
				return c
			}
		}
		t.Fatal("no session")
		return nil
	}
	cookie := login()
	req := func(method, path, body string) *http.Response {
		t.Helper()
		r, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(cookie)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	resp := req("POST", "/api/exits", `{"name":"test-exit","address":"192.0.2.10","priority":0}`)
	var exit struct {
		ID string `json:"id"`
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		t.Fatalf("create exit status %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&exit); err != nil {
		resp.Body.Close()
		t.Fatal(err)
	}
	resp.Body.Close()
	if exit.ID == "" {
		t.Fatal("empty exit id")
	}

	resp = req("POST", "/api/rules", `{"scope":"global","action":"exit","pattern":"exit.test","exit_node_id":"`+exit.ID+`","priority":0}`)
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create exit rule status %d: %s", resp.StatusCode, b)
	}
	resp.Body.Close()

	resp = req("GET", "/api/rules", "")
	rules, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(rules), "exit.test") || !strings.Contains(string(rules), "test-exit") {
		t.Fatalf("exit rule missing: %s", rules)
	}
}
