package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func fakeUpstream(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			for _, q := range r.Question {
				if q.Qtype == dns.TypeA {
					m.Answer = append(m.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   net.ParseIP("192.0.2.1"),
					})
				}
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func startTCPDNS(t *testing.T, truncate bool) string {
	t.Helper()
	lc, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	srv := &dns.Server{
		Listener: lc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			if truncate {
				m.Truncated = true
			} else {
				for _, q := range r.Question {
					if q.Qtype == dns.TypeA {
						m.Answer = append(m.Answer, &dns.A{
							Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
							A:   net.ParseIP("192.0.2.2"),
						})
					}
				}
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return lc.Addr().String()
}

func startUDPDNSTruncated(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp listen: %v", err)
	}
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Truncated = true
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := OpenStore(t.TempDir() + "/data.json")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := s.EnsureAdmin("password123"); err != nil {
		t.Fatalf("ensure admin: %v", err)
	}
	return s
}

func dohRequest(t *testing.T, url, token, name string, wantStatus int) *dns.Msg {
	t.Helper()
	return dohRequestAuth(t, url, "", token, name, wantStatus)
}

func dohRequestAuth(t *testing.T, url, username, password, name string, wantStatus int) *dns.Msg {
	t.Helper()
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), dns.TypeA)
	packed, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(packed))
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	if username != "" {
		req.SetBasicAuth(username, password)
	} else if password != "" {
		req.Header.Set("Authorization", "Bearer "+password)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != wantStatus {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		t.Fatalf("status = %d, want %d: %s", resp.StatusCode, wantStatus, string(body))
	}
	if wantStatus != http.StatusOK {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var out dns.Msg
	if err := out.Unpack(body); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	return &out
}

func TestDoHAllowBlockAndToken(t *testing.T) {
	store := newTestStore(t)
	upstream := fakeUpstream(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dns-query" {
			http.NotFound(w, r)
			return
		}
		NewDohServer(store, []string{upstream}).ServeHTTP(w, r)
	}))
	defer server.Close()

	_, token, err := store.AddDevice("test-device")
	if err != nil {
		t.Fatalf("add device: %v", err)
	}
	if _, err := store.AddRule("global", "", "block", "doubleclick.net", "", 0); err != nil {
		t.Fatalf("add block: %v", err)
	}

	allowed := dohRequest(t, server.URL+"/dns-query", token, "example.com", http.StatusOK)
	if allowed.Rcode != dns.RcodeSuccess || len(allowed.Answer) != 1 {
		t.Fatalf("unexpected allowed response: rcode=%d answers=%d", allowed.Rcode, len(allowed.Answer))
	}

	blocked := dohRequest(t, server.URL+"/dns-query", token, "doubleclick.net", http.StatusOK)
	if blocked.Rcode != dns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN, got rcode %d", blocked.Rcode)
	}

	dohRequest(t, server.URL+"/dns-query", "not-a-token", "example.com", http.StatusUnauthorized)
}

func TestDoHRetryTCPOnTruncatedUDP(t *testing.T) {
	store := newTestStore(t)
	udp := startUDPDNSTruncated(t)
	tcp := startTCPDNS(t, false)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dns-query" {
			http.NotFound(w, r)
			return
		}
		NewDohServer(store, []string{udp, tcp}).ServeHTTP(w, r)
	}))
	defer server.Close()

	_, token, err := store.AddDevice("truncation")
	if err != nil {
		t.Fatal(err)
	}
	resp := dohRequest(t, server.URL+"/dns-query", token, "large.test", http.StatusOK)
	if resp.Truncated {
		t.Fatal("expected non-truncated response after TCP retry")
	}
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "192.0.2.2" {
		t.Fatalf("unexpected answer: %+v", resp.Answer)
	}
}

func TestRulesPrecedenceAndBasicAuth(t *testing.T) {
	store := newTestStore(t)
	upstream := fakeUpstream(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		NewDohServer(store, []string{upstream}).ServeHTTP(w, r)
	}))
	defer server.Close()

	phone, phoneToken, err := store.AddDevice("phone")
	if err != nil {
		t.Fatalf("add phone: %v", err)
	}
	_, laptopToken, err := store.AddDevice("laptop")
	if err != nil {
		t.Fatalf("add laptop: %v", err)
	}
	// Global block that a device-level allow should override for phone only.
	if _, err := store.AddRule("global", "", "block", "blocked.test", "", 0); err != nil {
		t.Fatalf("global block: %v", err)
	}
	if _, err := store.AddRule("device", phone.ID, "allow", "blocked.test", "phone exception", 0); err != nil {
		t.Fatalf("device allow: %v", err)
	}
	// Device block must beat device allow.
	if _, err := store.AddRule("device", phone.ID, "allow", "both.test", "", 0); err != nil {
		t.Fatalf("device allow both: %v", err)
	}
	if _, err := store.AddRule("device", phone.ID, "block", "both.test", "", 0); err != nil {
		t.Fatalf("device block both: %v", err)
	}

	phoneAllowed := dohRequest(t, server.URL+"/dns-query", phoneToken, "blocked.test", http.StatusOK)
	if phoneAllowed.Rcode != dns.RcodeSuccess {
		t.Fatalf("phone expected allow via device allow, got rcode %d", phoneAllowed.Rcode)
	}
	laptopBlocked := dohRequest(t, server.URL+"/dns-query", laptopToken, "blocked.test", http.StatusOK)
	if laptopBlocked.Rcode != dns.RcodeNameError {
		t.Fatalf("laptop should be blocked, got rcode %d", laptopBlocked.Rcode)
	}

	phoneBlocked := dohRequest(t, server.URL+"/dns-query", phoneToken, "both.test", http.StatusOK)
	if phoneBlocked.Rcode != dns.RcodeNameError {
		t.Fatalf("device block should win over device allow, got rcode %d", phoneBlocked.Rcode)
	}

	logs := store.RecentLogs(100, phone.ID, "")
	foundAllow, foundBlock := false, false
	for _, l := range logs {
		if l.Domain == "blocked.test" && l.Action == "allow" && l.RuleID != "default" {
			foundAllow = true
		}
		if l.Domain == "both.test" && l.Action == "block" && l.RuleID != "default" {
			foundBlock = true
		}
	}
	if !foundAllow || !foundBlock {
		t.Fatalf("logs missing matched rule: allow=%v block=%v", foundAllow, foundBlock)
	}

	// iOS clients can use HTTP Basic auth: username=device ID, password=token.
	basic := dohRequestAuth(t, server.URL+"/dns-query", phone.ID, phoneToken, "blocked.test", http.StatusOK)
	if basic.Rcode != dns.RcodeSuccess {
		t.Fatalf("basic auth expected allow, got rcode %d", basic.Rcode)
	}
	dohRequestAuth(t, server.URL+"/dns-query", phone.ID, "wrong", "blocked.test", http.StatusUnauthorized)
}

func TestLastAdminGuard(t *testing.T) {
	store := newTestStore(t)
	users := store.UsersView()
	var admin *User
	for i := range users {
		if users[i].Role == RoleAdmin && users[i].Active {
			u := users[i]
			admin = &u
			break
		}
	}
	if admin == nil {
		t.Fatal("no admin")
	}
	if err := store.SetUser(admin.ID, RoleAdmin, false); err == nil {
		t.Fatal("expected last admin to be protected")
	}
	if err := store.DeleteUser(admin.ID); err == nil {
		t.Fatal("expected last admin deletion to be protected")
	}
	if _, err := store.CreateUser("otheradmin", "password123", RoleAdmin); err != nil {
		t.Fatalf("create second admin: %v", err)
	}
	if err := store.SetUser(admin.ID, RoleAdmin, false); err != nil {
		t.Fatalf("disable first admin with second admin: %v", err)
	}
}

func TestLegacyBlocklistMigration(t *testing.T) {
	path := t.TempDir() + "/data.json"
	raw := `{"version":1,"admin_hash":"","devices":[],"blocklist":[{"id":"x","pattern":"old.test","created":"2026-01-01T00:00:00Z"}]}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	action, _, _ := store.Evaluate("old.test", "device")
	if action != "block" {
		t.Fatalf("expected migrated block, got %s", action)
	}
	if len(store.RulesView()) != 1 {
		t.Fatalf("expected one migrated rule, got %d", len(store.RulesView()))
	}
}

func TestOpenStoreEmptyFile(t *testing.T) {
	path := t.TempDir() + "/data.json"
	if err := os.WriteFile(path, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(path)
	if err != nil {
		t.Fatalf("empty data file should start cleanly: %v", err)
	}
	if err := store.EnsureAdmin("password123"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.AddDevice("empty-test"); err != nil {
		t.Fatal(err)
	}
}

func TestQueryLogsPersist(t *testing.T) {
	store := newTestStore(t)
	d, _, err := store.AddDevice("persist")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.NoteQuery(d, "example.com", "A", "allow", "1.1.1.1:53", "default", ""); err != nil {
		t.Fatalf("note allow: %v", err)
	}
	if err := store.NoteQuery(d, "blocked.test", "A", "block", "", "rule-1", "blocked.test"); err != nil {
		t.Fatalf("note block: %v", err)
	}
	reload, err := OpenStore(store.path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	logs := reload.RecentLogs(10, "", "")
	if len(logs) != 2 {
		t.Fatalf("expected 2 logs after restart, got %d", len(logs))
	}
	devices := reload.DevicesView()
	if len(devices) != 1 || devices[0].Queries != 2 || devices[0].Blocked != 1 {
		t.Fatalf("unexpected counters after restart: %+v", devices)
	}
}

func TestDevicePlatforms(t *testing.T) {
	store := newTestStore(t)
	d, _, err := store.AddDeviceWithPlatform("pixel", "Android")
	if err != nil {
		t.Fatal(err)
	}
	if d.Platform != "android" {
		t.Fatalf("platform = %q, want android", d.Platform)
	}
	if _, _, err := store.AddDeviceWithPlatform("bad", "watch"); err == nil {
		t.Fatal("expected unsupported platform rejection")
	}
	legacy, _, err := store.AddDevice("legacy")
	if err != nil {
		t.Fatal(err)
	}
	if legacy.Platform != "other" {
		t.Fatalf("legacy platform = %q, want other", legacy.Platform)
	}
	p := "windows"
	updated, err := store.UpdateDeviceFull(d.ID, "", nil, &p)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Platform != "windows" {
		t.Fatalf("updated platform = %q, want windows", updated.Platform)
	}
	unchanged, err := store.UpdateDeviceFull(d.ID, "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if unchanged.Platform != "windows" {
		t.Fatalf("platform changed when not supplied: %q", unchanged.Platform)
	}
}

func TestAddRuleValidatesPatterns(t *testing.T) {
	store := newTestStore(t)
	for _, pattern := range []string{"https://url.test", "[*.bad", "a b.test"} {
		if _, err := store.AddRule("global", "", "block", pattern, "", 0); err == nil {
			t.Errorf("expected rejection for %q", pattern)
		}
	}
	rule, err := store.AddRule("global", "", "block", "dot.test.", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if rule.Pattern != "dot.test" {
		t.Fatalf("expected trailing dot normalized, got %q", rule.Pattern)
	}
	rule, err = store.AddRule("global", "", "block", "münich.de", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rule.Pattern, "xn--") || !strings.HasSuffix(rule.Pattern, ".de") {
		t.Fatalf("expected IDN A-label, got %q", rule.Pattern)
	}
}

func TestGlobalAllowOverridesGlobalBlock(t *testing.T) {
	store := newTestStore(t)
	if _, err := store.AddRule("global", "", "block", "blocked.test", "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddRule("global", "", "allow", "good.blocked.test", "", 0); err != nil {
		t.Fatal(err)
	}
	action, _, _ := store.Evaluate("good.blocked.test", "device")
	if action != "allow" {
		t.Fatalf("expected global allow to override global block, got %s", action)
	}
	action, _, _ = store.Evaluate("blocked.test", "device")
	if action != "block" {
		t.Fatalf("expected block for non-allow domain, got %s", action)
	}
}

func TestDeleteDeviceRemovesAllDeviceRules(t *testing.T) {
	permutations := [][]int{
		{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0},
	}
	for _, order := range permutations {
		t.Run(fmt.Sprint(order), func(t *testing.T) {
			store := newTestStore(t)
			deviceA, _, err := store.AddDevice("a")
			if err != nil {
				t.Fatal(err)
			}
			deviceB, _, err := store.AddDevice("b")
			if err != nil {
				t.Fatal(err)
			}
			add := func(kind int) Rule {
				var r Rule
				var err error
				switch kind {
				case 0:
					r, err = store.AddRule("global", "", "block", "global.test", "", 0)
				case 1:
					r, err = store.AddRule("device", deviceA.ID, "block", "a.test", "", 0)
				case 2:
					r, err = store.AddRule("device", deviceB.ID, "allow", "b.test", "", 0)
				}
				if err != nil {
					t.Fatal(err)
				}
				return r
			}
			for _, kind := range order {
				add(kind)
			}
			if err := store.DeleteDevice(deviceA.ID); err != nil {
				t.Fatalf("delete: %v", err)
			}
			rules := store.RulesView()
			if len(rules) != 2 {
				t.Fatalf("expected global + B rule, got %d: %+v", len(rules), rules)
			}
			for _, r := range rules {
				if r.Scope == "device" && r.DeviceID == deviceA.ID {
					t.Fatalf("orphan device rule remains: %+v", r)
				}
			}
			if _, ok := store.getDevice(deviceA.ID); ok {
				t.Fatal("device still exists")
			}
			if _, ok := store.getDevice(deviceB.ID); !ok {
				t.Fatal("device B was deleted too")
			}
		})
	}
}

func TestAPIRoleMatrix(t *testing.T) {
	store := newTestStore(t)
	operator, err := store.CreateUser("operator", "password123", RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	viewer, err := store.CreateUser("viewer", "password123", RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	device, _, err := store.AddDevice("matrix")
	if err != nil {
		t.Fatal(err)
	}
	rule, err := store.AddRule("global", "", "block", "matrix.test", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(newAPI(store).routes())
	defer srv.Close()

	login := func(username string) *http.Cookie {
		t.Helper()
		resp, err := http.Post(srv.URL+"/api/login", "application/json", bytes.NewBufferString(`{"username":"`+username+`","password":"password123"}`))
		if err != nil {
			t.Fatalf("login: %v", err)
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
		t.Fatal("no session cookie")
		return nil
	}
	request := func(method, path, body string, cookie *http.Cookie) int {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+path, bytes.NewBufferString(body))
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("do: %v", err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	viewerCookie := login("viewer")
	operatorCookie := login("operator")

	viewerAttempts := []struct {
		method, path, body string
	}{
		{"PATCH", "/api/devices/" + device.ID, `{"enabled":false}`},
		{"POST", "/api/rules", `{"scope":"global","action":"block","pattern":"x.test"}`},
		{"PATCH", "/api/rules/" + rule.ID, `{"enabled":false}`},
		{"DELETE", "/api/rules/" + rule.ID, ""},
		{"POST", "/api/users", `{"username":"x","password":"password123","role":"viewer"}`},
		{"PATCH", "/api/users/" + operator.ID, `{"active":false}`},
		{"DELETE", "/api/users/" + viewer.ID, ""},
	}
	for _, tc := range viewerAttempts {
		if got := request(tc.method, tc.path, tc.body, viewerCookie); got != http.StatusForbidden {
			t.Errorf("viewer %s %s = %d, want 403", tc.method, tc.path, got)
		}
	}
	if got := request("GET", "/api/users", "", viewerCookie); got != http.StatusForbidden {
		t.Errorf("viewer GET users = %d, want 403", got)
	}

	operatorAttempts := []struct {
		method, path, body string
	}{
		{"POST", "/api/users", `{"username":"x","password":"password123","role":"viewer"}`},
		{"PATCH", "/api/users/" + operator.ID, `{"active":false}`},
		{"DELETE", "/api/users/" + viewer.ID, ""},
	}
	for _, tc := range operatorAttempts {
		if got := request(tc.method, tc.path, tc.body, operatorCookie); got != http.StatusForbidden {
			t.Errorf("operator %s %s = %d, want 403", tc.method, tc.path, got)
		}
	}
	if got := request("POST", "/api/devices", `{"name":"op-device"}`, operatorCookie); got != http.StatusOK {
		t.Errorf("operator create device = %d, want 200", got)
	}
	if got := request("POST", "/api/rules", `{"scope":"global","action":"block","pattern":"op.test"}`, operatorCookie); got != http.StatusOK {
		t.Errorf("operator create rule = %d, want 200", got)
	}
	if got := request("PATCH", "/api/devices/"+device.ID, `{"enabled":false}`, operatorCookie); got != http.StatusOK {
		t.Errorf("operator update device = %d, want 200", got)
	}
}

func TestClientIPTrustedProxy(t *testing.T) {
	api := newAPI(newTestStore(t))
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.9")
	if got := api.clientIP(req); got != "203.0.113.9" {
		t.Fatalf("trusted proxy client IP = %q, want 203.0.113.9", got)
	}
	req.RemoteAddr = "8.8.8.8:12345"
	if got := api.clientIP(req); got != "8.8.8.8" {
		t.Fatalf("untrusted client IP = %q, want 8.8.8.8", got)
	}
}

func TestUpdateUserPreservesActive(t *testing.T) {
	store := newTestStore(t)
	target, err := store.CreateUser("target", "password123", RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetUser(target.ID, RoleViewer, false); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(newAPI(store).routes())
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/api/login", "application/json", bytes.NewBufferString(`{"username":"admin","password":"password123"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login = %d", resp.StatusCode)
	}
	var adminCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "devdns_session" {
			adminCookie = c
		}
	}
	if adminCookie == nil {
		t.Fatal("no admin session")
	}
	req, _ := http.NewRequest(http.MethodPatch, srv.URL+"/api/users/"+target.ID, bytes.NewBufferString(`{"role":"operator"}`))
	req.AddCookie(adminCookie)
	req.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("patch = %d", resp2.StatusCode)
	}
	for _, u := range store.UsersView() {
		if u.ID == target.ID {
			if u.Active {
				t.Fatalf("expected target to remain inactive, got %+v", u)
			}
			if u.Role != RoleOperator {
				t.Fatalf("expected role update, got %+v", u)
			}
		}
	}
}

func TestResetPasswordRevokesSessions(t *testing.T) {
	store := newTestStore(t)
	admin := store.UsersView()[0]
	if admin.Role != RoleAdmin {
		t.Fatal("expected first user to be admin")
	}
	srv := httptest.NewServer(newAPI(store).routes())
	defer srv.Close()

	login := func(password string) (*http.Cookie, int) {
		t.Helper()
		resp, err := http.Post(srv.URL+"/api/login", "application/json", bytes.NewBufferString(`{"username":"admin","password":"`+password+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, resp.StatusCode
		}
		for _, c := range resp.Cookies() {
			if c.Name == "devdns_session" {
				return c, http.StatusOK
			}
		}
		return nil, http.StatusUnauthorized
	}
	oldCookie, status := login("password123")
	if status != http.StatusOK {
		t.Fatalf("login = %d", status)
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/users/"+admin.ID+"/password", bytes.NewBufferString(`{"password":"newpassword123"}`))
	req.AddCookie(oldCookie)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reset = %d", resp.StatusCode)
	}
	req2, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/me", nil)
	req2.AddCookie(oldCookie)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old session after reset = %d, want 401", resp2.StatusCode)
	}
	if cookie, status := login("password123"); status == http.StatusOK && cookie != nil {
		t.Fatal("old password still works")
	}
	if cookie, status := login("newpassword123"); status != http.StatusOK || cookie == nil {
		t.Fatalf("new password login = %d", status)
	}
}

func TestAPIRequiresJSONContentType(t *testing.T) {
	store := newTestStore(t)
	srv := httptest.NewServer(newAPI(store).routes())
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/api/login", "text/plain", bytes.NewBufferString(`{"username":"admin","password":"password123"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("non-JSON content-type = %d, want 400", resp.StatusCode)
	}
}

func TestLoginRateLimit(t *testing.T) {
	store := newTestStore(t)
	srv := httptest.NewServer(newAPI(store).routes())
	defer srv.Close()

	statuses := make([]int, 0, 12)
	for i := 0; i < 12; i++ {
		resp, err := http.Post(srv.URL+"/api/login", "application/json", bytes.NewBufferString(`{"username":"admin","password":"wrong"}`))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		statuses = append(statuses, resp.StatusCode)
	}
	for i, status := range statuses {
		if i < loginMaxFailures && status != http.StatusUnauthorized {
			t.Errorf("attempt %d = %d, want 401", i+1, status)
		}
		if i >= loginMaxFailures && status != http.StatusTooManyRequests {
			t.Errorf("attempt %d = %d, want 429", i+1, status)
		}
	}
}

func TestAPIRoles(t *testing.T) {
	store := newTestStore(t)
	if _, err := store.CreateUser("operator", "password123", RoleOperator); err != nil {
		t.Fatalf("create operator: %v", err)
	}
	if _, err := store.CreateUser("viewer", "password123", RoleViewer); err != nil {
		t.Fatalf("create viewer: %v", err)
	}
	srv := httptest.NewServer(newAPI(store).routes())
	defer srv.Close()

	login := func(username, password string) *http.Cookie {
		t.Helper()
		resp, err := http.Post(srv.URL+"/api/login", "application/json", bytes.NewBufferString(`{"username":"`+username+`","password":"`+password+`"}`))
		if err != nil {
			t.Fatalf("login: %v", err)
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
		t.Fatalf("no session cookie")
		return nil
	}
	request := func(method, url string, cookie *http.Cookie, body string) int {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+url, bytes.NewBufferString(body))
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("do: %v", err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	operatorCookie := login("operator", "password123")
	if got := request("GET", "/api/users", operatorCookie, ""); got != http.StatusForbidden {
		t.Fatalf("operator should not list users, got %d", got)
	}
	if got := request("POST", "/api/rules", operatorCookie, `{"scope":"global","action":"block","pattern":"nope.test"}`); got != http.StatusOK {
		t.Fatalf("operator should create rules, got %d", got)
	}

	viewerCookie := login("viewer", "password123")
	if got := request("GET", "/api/users", viewerCookie, ""); got != http.StatusForbidden {
		t.Fatalf("viewer should not list users, got %d", got)
	}
	if got := request("POST", "/api/devices", viewerCookie, `{"name":"x"}`); got != http.StatusForbidden {
		t.Fatalf("viewer should not create devices, got %d", got)
	}
	if got := request("GET", "/api/logs", viewerCookie, ""); got != http.StatusOK {
		t.Fatalf("viewer should read logs, got %d", got)
	}
}
