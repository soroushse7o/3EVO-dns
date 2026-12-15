package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image/png"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pquerna/otp/totp"
)

type session struct {
	userID string
	exp    time.Time
}

type API struct {
	store          *Store
	ca             *CA
	ldap           *LDAPConfig
	mu             sync.Mutex
	sessions       map[string]session
	login          *loginLimiter
	trustedProxies []*net.IPNet
}

type loginFailure struct {
	count   int
	expires time.Time
}

type loginLimiter struct {
	mu       sync.Mutex
	failures map[string]*loginFailure
}

const (
	loginMaxFailures = 10
	loginWindow      = 10 * time.Minute
)

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{failures: map[string]*loginFailure{}}
}

func (l *loginLimiter) blocked(keys ...string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for _, key := range keys {
		f := l.failures[key]
		if f == nil {
			continue
		}
		if now.After(f.expires) {
			delete(l.failures, key)
			continue
		}
		if f.count >= loginMaxFailures {
			return true
		}
	}
	return false
}

func (l *loginLimiter) fail(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for _, key := range keys {
		f := l.failures[key]
		if f == nil || now.After(f.expires) {
			f = &loginFailure{expires: now.Add(loginWindow)}
			l.failures[key] = f
		}
		f.count++
	}
	if len(l.failures) > 4096 {
		for key, f := range l.failures {
			if now.After(f.expires) {
				delete(l.failures, key)
			}
		}
	}
}

func (l *loginLimiter) reset(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, key := range keys {
		delete(l.failures, key)
	}
}

func parseTrustedProxies(csv string) ([]*net.IPNet, error) {
	if strings.TrimSpace(csv) == "" {
		return nil, nil
	}
	var out []*net.IPNet
	for _, part := range strings.Split(csv, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		_, network, err := net.ParseCIDR(part)
		if err != nil {
			return nil, err
		}
		out = append(out, network)
	}
	return out, nil
}

func newAPI(store *Store) *API {
	return newAPIWithCA(store, nil)
}

func newAPIWithCA(store *Store, ca *CA) *API {
	_, loopback4, _ := net.ParseCIDR("127.0.0.0/8")
	_, loopback6, _ := net.ParseCIDR("::1/128")
	return &API{
		store:          store,
		ca:             ca,
		sessions:       map[string]session{},
		login:          newLoginLimiter(),
		trustedProxies: []*net.IPNet{loopback4, loopback6},
	}
}

func (a *API) isTrustedProxy(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, network := range a.trustedProxies {
		if network.Contains(parsed) {
			return true
		}
	}
	return false
}

// clientIP uses X-Forwarded-For only when the direct peer is a trusted proxy.
// It walks from the right so a client-supplied leftmost value is ignored when
// a trusted proxy appended the real peer.
func (a *API) clientIP(r *http.Request) string {
	remote := r.RemoteAddr
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	if !a.isTrustedProxy(remote) {
		return remote
	}
	xf := r.Header.Get("X-Forwarded-For")
	if xf == "" {
		return remote
	}
	parts := strings.Split(xf, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		candidate := strings.TrimSpace(parts[i])
		if net.ParseIP(candidate) != nil && !a.isTrustedProxy(candidate) {
			return candidate
		}
	}
	return remote
}

type deviceView struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Platform  string `json:"platform"`
	Enabled   bool   `json:"enabled"`
	Created   string `json:"created"`
	LastSeen  string `json:"last_seen,omitempty"`
	Queries   int64  `json:"queries"`
	Blocked   int64  `json:"blocked"`
	RuleCount int    `json:"rule_count"`
}

type ruleView struct {
	ID            string `json:"id"`
	Scope         string `json:"scope"`
	DeviceID      string `json:"device_id,omitempty"`
	DeviceName    string `json:"device_name,omitempty"`
	Action        string `json:"action"`
	Pattern       string `json:"pattern"`
	NodeID        string `json:"node_id,omitempty"`
	NodeName      string `json:"node_name,omitempty"`
	ExitNodeID    string `json:"exit_node_id,omitempty"`
	ExitNodeName  string `json:"exit_node_name,omitempty"`
	L4Protocol    string `json:"l4_protocol,omitempty"`
	L4Destination string `json:"l4_destination,omitempty"`
	L4Port        int    `json:"l4_port,omitempty"`
	Enabled       bool   `json:"enabled"`
	Priority      int    `json:"priority"`
	Created       string `json:"created"`
	Note          string `json:"note,omitempty"`
}

type userView struct {
	ID          string `json:"id"`
	Username    string `json:"username"`
	Role        string `json:"role"`
	Active      bool   `json:"active"`
	TotpEnabled bool   `json:"totp_enabled"`
	Created     string `json:"created"`
	LastLogin   string `json:"last_login,omitempty"`
}

func (a *API) deviceView(d Device, rules []Rule) deviceView {
	vc := deviceView{
		ID: d.ID, Name: d.Name, Platform: platformOf(d), Enabled: d.Enabled, Created: d.Created,
		LastSeen: d.LastSeen, Queries: d.Queries, Blocked: d.Blocked,
	}
	for _, r := range rules {
		if r.Scope == "device" && r.DeviceID == d.ID {
			vc.RuleCount++
		}
	}
	return vc
}

func (a *API) ruleView(r Rule, devices []Device) ruleView {
	v := ruleView{
		ID: r.ID, Scope: r.Scope, DeviceID: r.DeviceID, Action: r.Action,
		Pattern: r.Pattern, Enabled: r.Enabled, Priority: r.Priority,
		Created: r.Created, Note: r.Note, NodeID: r.NodeID, ExitNodeID: r.ExitNodeID,
		L4Protocol: r.L4Protocol, L4Destination: r.L4Destination, L4Port: r.L4Port,
	}
	if r.Scope == "device" {
		for _, d := range devices {
			if d.ID == r.DeviceID {
				v.DeviceName = d.Name
				break
			}
		}
	}
	if r.NodeID != "" {
		if n, ok := a.store.NodeByID(r.NodeID); ok {
			v.NodeName = n.Name
		}
	}
	if r.ExitNodeID != "" {
		if n, ok := a.store.ExitByID(r.ExitNodeID); ok {
			v.ExitNodeName = n.Name
		}
	}
	return v
}

func (a *API) publicUsers() []userView {
	users := a.store.UsersView()
	out := make([]userView, 0, len(users))
	for _, u := range users {
		_, mfa := a.store.MFAForUser(u.ID)
		out = append(out, userView{
			ID: u.ID, Username: u.Username, Role: u.Role, Active: u.Active,
			TotpEnabled: mfa, Created: u.Created, LastLogin: u.LastLogin,
		})
	}
	return out
}

func (a *API) current(r *http.Request) (User, bool) {
	c, err := r.Cookie("devdns_session")
	if err != nil {
		return User{}, false
	}
	a.mu.Lock()
	s, ok := a.sessions[c.Value]
	if !ok || time.Now().After(s.exp) {
		if ok {
			delete(a.sessions, c.Value)
		}
		a.mu.Unlock()
		return User{}, false
	}
	userID := s.userID
	a.mu.Unlock()
	u, ok := a.store.UserByID(userID)
	if !ok || !u.Active {
		return User{}, false
	}
	return u, true
}

type userHandler func(http.ResponseWriter, *http.Request, User)

func (a *API) require(roles ...string) func(userHandler) http.Handler {
	return func(next userHandler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u, ok := a.current(r)
			if !ok {
				writeErr(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			if len(roles) > 0 {
				allowed := false
				for _, want := range roles {
					if u.Role == want {
						allowed = true
						break
					}
				}
				if !allowed {
					writeErr(w, http.StatusForbidden, "forbidden")
					return
				}
			}
			next(w, r, u)
		})
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) error {
	defer r.Body.Close()
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if !strings.HasPrefix(ct, "application/json") {
		return fmt.Errorf("unsupported content type: %q", r.Header.Get("Content-Type"))
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	return dec.Decode(v)
}

func (a *API) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTP     string `json:"totp"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	userKey := strings.ToLower(strings.TrimSpace(in.Username))
	ipKey := a.clientIP(r)
	keys := []string{"ip:" + ipKey, "user:" + userKey}
	if a.login.blocked(keys...) {
		writeErr(w, http.StatusTooManyRequests, "too many login attempts; try again later")
		return
	}
	var u User
	if a.ldap != nil {
		ok, err := a.ldap.Authenticate(in.Username, in.Password)
		if err != nil {
			writeErr(w, http.StatusBadGateway, "ldap authentication error")
			return
		}
		if !ok {
			a.login.fail(keys...)
			writeErr(w, http.StatusUnauthorized, "invalid username or password")
			return
		}
		u, ok = a.store.UserByUsername(in.Username)
		if !ok || !u.Active {
			a.login.fail(keys...)
			writeErr(w, http.StatusUnauthorized, "invalid username or password")
			return
		}
	} else {
		var ok bool
		u, ok = a.store.Authenticate(in.Username, in.Password)
		if !ok {
			a.login.fail(keys...)
			writeErr(w, http.StatusUnauthorized, "invalid username or password")
			return
		}
	}
	if mfa, has := a.store.MFAForUser(u.ID); has && mfa.Secret != "" {
		if in.TOTP == "" {
			a.login.fail(keys...)
			writeErr(w, http.StatusUnauthorized, "invalid username or password")
			return
		}
		ok, err := a.store.VerifyMFA(u.ID, in.TOTP)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "could not verify second factor")
			return
		}
		if !ok {
			a.login.fail(keys...)
			writeErr(w, http.StatusUnauthorized, "invalid username or password")
			return
		}
	}
	a.login.reset(keys...)
	token, err := randomToken()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "session error")
		return
	}
	a.mu.Lock()
	a.sessions[token] = session{userID: u.ID, exp: time.Now().Add(12 * time.Hour)}
	a.mu.Unlock()
	secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name: "devdns_session", Value: token, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: secure, Expires: time.Now().Add(12 * time.Hour),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": u.Username, "role": u.Role})
}

func (a *API) revokeSessionsForUser(userID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for token, s := range a.sessions {
		if s.userID == userID {
			delete(a.sessions, token)
		}
	}
}

func (a *API) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("devdns_session"); err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "devdns_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service": "devdns"})
}

func (a *API) handleMe(w http.ResponseWriter, r *http.Request, u User) {
	writeJSON(w, http.StatusOK, map[string]any{"username": u.Username, "role": u.Role})
}

func (a *API) handleV2Summary(w http.ResponseWriter, r *http.Request, _ User) {
	devices := a.store.DevicesView()
	rules := a.store.RulesView()
	users := a.store.UsersView()
	groups := a.store.GroupsView()
	var queries, blocked int64
	for _, d := range devices {
		queries += d.Queries
		blocked += d.Blocked
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"api_version": 2,
		"version":     4,
		"devices":     len(devices),
		"rules":       len(rules),
		"groups":      len(groups),
		"agents":      len(a.store.AgentsView()),
		"users":       len(users),
		"queries":     queries,
		"blocked":     blocked,
	})
}

func (a *API) handleVersion(w http.ResponseWriter, r *http.Request, _ User) {
	writeJSON(w, http.StatusOK, map[string]any{
		"version":      appVersion,
		"data_version": a.store.data.Version,
		"api_version":  2,
	})
}

func (a *API) handleSummary(w http.ResponseWriter, r *http.Request, _ User) {
	devices := a.store.DevicesView()
	rules := a.store.RulesView()
	users := a.store.UsersView()
	var queries, blocked int64
	for _, d := range devices {
		queries += d.Queries
		blocked += d.Blocked
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version": 4,
		"devices": len(devices),
		"rules":   len(rules),
		"users":   len(users),
		"queries": queries,
		"blocked": blocked,
	})
}

func (a *API) handleListDevices(w http.ResponseWriter, r *http.Request, _ User) {
	devices := a.store.DevicesView()
	rules := a.store.RulesView()
	out := make([]deviceView, 0, len(devices))
	for _, d := range devices {
		out = append(out, a.deviceView(d, rules))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handleCreateDevice(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin && u.Role != RoleOperator {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	var in struct {
		Name     string `json:"name"`
		Platform string `json:"platform"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	platform, err := normalizePlatform(in.Platform)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	d, token, err := a.store.AddDeviceWithPlatform(in.Name, platform)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": a.deviceView(d, a.store.RulesView()), "token": token})
}

func (a *API) handleUpdateDevice(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin && u.Role != RoleOperator {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	id := r.PathValue("id")
	var in struct {
		Name     string  `json:"name"`
		Enabled  *bool   `json:"enabled"`
		Platform *string `json:"platform"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	var platform *string
	if in.Platform != nil {
		p, err := normalizePlatform(*in.Platform)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		platform = &p
	}
	d, err := a.store.UpdateDeviceFull(id, in.Name, in.Enabled, platform)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, a.deviceView(d, a.store.RulesView()))
}

func (a *API) handleRotateDevice(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin && u.Role != RoleOperator {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	d, token, err := a.store.RotateToken(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": a.deviceView(d, a.store.RulesView()), "token": token})
}

func (a *API) handleDeleteDevice(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin && u.Role != RoleOperator {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	if err := a.store.DeleteDevice(r.PathValue("id")); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) handleListRules(w http.ResponseWriter, r *http.Request, _ User) {
	rules := a.store.RulesView()
	devices := a.store.DevicesView()
	out := make([]ruleView, 0, len(rules))
	for _, r := range rules {
		out = append(out, a.ruleView(r, devices))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handleCreateRule(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin && u.Role != RoleOperator {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	var in struct {
		Scope         string `json:"scope"`
		DeviceID      string `json:"device_id"`
		Action        string `json:"action"`
		Pattern       string `json:"pattern"`
		NodeID        string `json:"node_id"`
		ExitNodeID    string `json:"exit_node_id"`
		L4Protocol    string `json:"l4_protocol"`
		L4Destination string `json:"l4_destination"`
		L4Port        int    `json:"l4_port"`
		Note          string `json:"note"`
		Priority      int    `json:"priority"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if in.Scope == "device" {
		if _, ok := a.store.getDevice(in.DeviceID); !ok {
			writeErr(w, http.StatusBadRequest, "device not found")
			return
		}
	}
	if in.Action == "proxy" {
		if in.NodeID == "" {
			writeErr(w, http.StatusBadRequest, "node_id is required for proxy rules")
			return
		}
		if _, ok := a.store.NodeByID(in.NodeID); !ok {
			writeErr(w, http.StatusBadRequest, "node not found")
			return
		}
	} else if in.NodeID != "" {
		writeErr(w, http.StatusBadRequest, "node_id is only allowed for proxy rules")
		return
	}
	if in.Action == "exit" || in.Action == "l4" {
		if in.ExitNodeID == "" {
			writeErr(w, http.StatusBadRequest, "exit_node_id is required for exit/l4 rules")
			return
		}
		if _, ok := a.store.ExitByID(in.ExitNodeID); !ok {
			writeErr(w, http.StatusBadRequest, "exit node not found")
			return
		}
	} else if in.ExitNodeID != "" {
		writeErr(w, http.StatusBadRequest, "exit_node_id is only allowed for exit/l4 rules")
		return
	}
	if in.Action == "exit" && (in.L4Protocol != "" || in.L4Destination != "" || in.L4Port != 0) {
		writeErr(w, http.StatusBadRequest, "l4 fields are only allowed for l4 rules")
		return
	}
	if in.Action != "exit" && in.Action != "l4" && (in.L4Protocol != "" || in.L4Destination != "" || in.L4Port != 0) {
		writeErr(w, http.StatusBadRequest, "l4 fields are only allowed for l4 rules")
		return
	}
	if in.Action == "l4" {
		if in.ExitNodeID == "" {
			writeErr(w, http.StatusBadRequest, "exit_node_id is required for l4 rules")
			return
		}
		if _, ok := a.store.ExitByID(in.ExitNodeID); !ok {
			writeErr(w, http.StatusBadRequest, "exit node not found")
			return
		}
		if in.L4Protocol != "tcp" && in.L4Protocol != "udp" {
			writeErr(w, http.StatusBadRequest, "l4_protocol must be tcp or udp")
			return
		}
		if _, _, err := net.SplitHostPort(in.L4Destination); err != nil {
			writeErr(w, http.StatusBadRequest, "l4_destination must be host:port")
			return
		}
		if in.L4Port < 1 || in.L4Port > 65535 {
			writeErr(w, http.StatusBadRequest, "l4_port must be 1-65535")
			return
		}
	}
	var rule Rule
	var err error
	if in.Action == "l4" {
		rule, err = a.store.AddL4Rule(in.Scope, in.DeviceID, in.Pattern, in.ExitNodeID, in.L4Protocol, in.L4Destination, in.L4Port, in.Priority)
	} else {
		rule, err = a.store.AddRuleFullEx(in.Scope, in.DeviceID, in.Action, in.Pattern, in.NodeID, in.ExitNodeID, in.Note, in.Priority)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	syncL4()
	writeJSON(w, http.StatusOK, a.ruleView(rule, a.store.DevicesView()))
}

func (a *API) handleToggleRule(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin && u.Role != RoleOperator {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &in); err != nil || in.Enabled == nil {
		writeErr(w, http.StatusBadRequest, "enabled is required")
		return
	}
	rule, err := a.store.SetRuleEnabled(r.PathValue("id"), *in.Enabled)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	syncL4()
	writeJSON(w, http.StatusOK, a.ruleView(rule, a.store.DevicesView()))
}

func (a *API) handleDeleteRule(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin && u.Role != RoleOperator {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	if err := a.store.DeleteRule(r.PathValue("id")); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	syncL4()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) handleIssueCertificate(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	if a.ca == nil {
		writeErr(w, http.StatusServiceUnavailable, "device certificate CA is not configured")
		return
	}
	d, ok := a.store.DeviceByID(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "device not found")
		return
	}
	certPEM, keyPEM, sha, notAfter, err := a.ca.IssueClientCert(d.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not issue certificate")
		return
	}
	if _, err := a.store.SetDeviceCert(d.ID, sha); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save certificate fingerprint")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"device_id": d.ID,
		"cert_pem":  string(certPEM),
		"key_pem":   string(keyPEM),
		"sha256":    sha,
		"not_after": notAfter.UTC().Format(time.RFC3339),
		"note":      "The private key is shown once. Import it in your DoT/DoQ client along with this certificate.",
	})
}

type exitNodeView struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Address   string `json:"address"`
	Enabled   bool   `json:"enabled"`
	Priority  int    `json:"priority"`
	Created   string `json:"created"`
	RuleCount int    `json:"rule_count"`
}

func (a *API) exitView(n ExitNode) exitNodeView {
	v := exitNodeView{ID: n.ID, Name: n.Name, Address: n.Address, Enabled: n.Enabled, Priority: n.Priority, Created: n.Created}
	for _, r := range a.store.RulesView() {
		if r.ExitNodeID == n.ID {
			v.RuleCount++
		}
	}
	return v
}

type groupView struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Pattern       string   `json:"pattern,omitempty"`
	Regex         string   `json:"regex,omitempty"`
	Geosite       string   `json:"geosite,omitempty"`
	ExitIDs       []string `json:"exit_ids"`
	ExitNames     []string `json:"exit_names"`
	L4Protocol    string   `json:"l4_protocol,omitempty"`
	L4Destination string   `json:"l4_destination,omitempty"`
	L4Port        int      `json:"l4_port,omitempty"`
	Enabled       bool     `json:"enabled"`
	Priority      int      `json:"priority"`
	Created       string   `json:"created"`
	Note          string   `json:"note,omitempty"`
}

func (a *API) groupView(g Group) groupView {
	v := groupView{ID: g.ID, Name: g.Name, Pattern: g.Pattern, Regex: g.Regex, Geosite: g.Geosite,
		ExitIDs: append([]string(nil), g.ExitIDs...), L4Protocol: g.L4Protocol, L4Destination: g.L4Destination,
		L4Port: g.L4Port, Enabled: g.Enabled, Priority: g.Priority, Created: g.Created, Note: g.Note}
	for _, id := range g.ExitIDs {
		if e, ok := a.store.ExitByID(id); ok {
			v.ExitNames = append(v.ExitNames, e.Name)
		}
	}
	return v
}

type settingsView struct {
	DefaultAction string `json:"default_action"`
}

func (a *API) handleGetSettings(w http.ResponseWriter, r *http.Request, _ User) {
	writeJSON(w, http.StatusOK, settingsView{DefaultAction: a.store.GetDefaultAction()})
}

func (a *API) handleUpdateSettings(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin && u.Role != RoleOperator {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	var in struct {
		DefaultAction string `json:"default_action"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := a.store.SetDefaultAction(in.DefaultAction); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, settingsView{DefaultAction: a.store.GetDefaultAction()})
}

type groupInput struct {
	Name          string   `json:"name"`
	Pattern       string   `json:"pattern,omitempty"`
	Regex         string   `json:"regex,omitempty"`
	Geosite       string   `json:"geosite,omitempty"`
	ExitIDs       []string `json:"exit_ids"`
	L4Protocol    string   `json:"l4_protocol,omitempty"`
	L4Destination string   `json:"l4_destination,omitempty"`
	L4Port        int      `json:"l4_port,omitempty"`
	Priority      int      `json:"priority"`
	Enabled       bool     `json:"enabled"`
	Note          string   `json:"note,omitempty"`
}

func (a *API) handleListGroups(w http.ResponseWriter, r *http.Request, _ User) {
	groups := a.store.GroupsView()
	out := make([]groupView, 0, len(groups))
	for _, g := range groups {
		out = append(out, a.groupView(g))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handleGetGroup(w http.ResponseWriter, r *http.Request, _ User) {
	g, ok := a.store.GroupByID(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "group not found")
		return
	}
	writeJSON(w, http.StatusOK, a.groupView(g))
}

func (a *API) handleCreateGroup(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin && u.Role != RoleOperator {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	var in groupInput
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	g, err := a.store.AddGroup(in.Name, in.Pattern, in.Regex, in.Geosite, in.ExitIDs, in.L4Protocol, in.L4Destination, in.L4Port, in.Priority, in.Note)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, a.groupView(g))
}

func (a *API) handleUpdateGroup(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin && u.Role != RoleOperator {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	var in groupInput
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	g, err := a.store.UpdateGroup(r.PathValue("id"), in.Name, in.Pattern, in.Regex, in.Geosite, in.ExitIDs, in.L4Protocol, in.L4Destination, in.L4Port, in.Priority, in.Enabled, in.Note)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, a.groupView(g))
}

func (a *API) handleDeleteGroup(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin && u.Role != RoleOperator {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	if err := a.store.DeleteGroup(r.PathValue("id")); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type agentView struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	ExitID   string `json:"exit_id"`
	ExitName string `json:"exit_name"`
	Enabled  bool   `json:"enabled"`
	LastSeen string `json:"last_seen,omitempty"`
	Version  string `json:"version,omitempty"`
	Created  string `json:"created"`
}

func (a *API) agentView(az ExitAgent) agentView {
	v := agentView{ID: az.ID, Name: az.Name, ExitID: az.ExitID, Enabled: az.Enabled, LastSeen: az.LastSeen, Version: az.Version, Created: az.Created}
	if e, ok := a.store.ExitByID(az.ExitID); ok {
		v.ExitName = e.Name
	}
	return v
}

type agentInput struct {
	Name   string `json:"name"`
	ExitID string `json:"exit_id"`
}

func (a *API) handleListAgents(w http.ResponseWriter, r *http.Request, _ User) {
	agents := a.store.AgentsView()
	out := make([]agentView, 0, len(agents))
	for _, az := range agents {
		out = append(out, a.agentView(az))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handleGetAgent(w http.ResponseWriter, r *http.Request, _ User) {
	az, ok := a.store.AgentByID(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "agent not found")
		return
	}
	writeJSON(w, http.StatusOK, a.agentView(az))
}

func (a *API) handleCreateAgent(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin && u.Role != RoleOperator {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	var in agentInput
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	az, err := a.store.AddExitAgent(in.Name, in.ExitID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, a.agentView(az))
}

func (a *API) handleToggleAgent(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin && u.Role != RoleOperator {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &in); err != nil || in.Enabled == nil {
		writeErr(w, http.StatusBadRequest, "enabled is required")
		return
	}
	az, err := a.store.SetAgentEnabled(r.PathValue("id"), *in.Enabled)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, a.agentView(az))
}

func (a *API) handleDeleteAgent(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin && u.Role != RoleOperator {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	if err := a.store.DeleteAgent(r.PathValue("id")); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) handleIssueAgentCertificate(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	if a.ca == nil {
		writeErr(w, http.StatusServiceUnavailable, "CA is not configured")
		return
	}
	az, ok := a.store.AgentByID(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "agent not found")
		return
	}
	certPEM, keyPEM, sha, notAfter, err := a.ca.IssueClientCert("agent:" + az.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not issue agent certificate")
		return
	}
	if _, err := a.store.SetAgentCert(az.ID, sha); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save agent certificate")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"agent_id": az.ID, "cert_pem": string(certPEM), "key_pem": string(keyPEM),
		"sha256": sha, "not_after": notAfter.UTC().Format(time.RFC3339),
		"note": "The private key is shown once. Use it with the exit agent mTLS client.",
	})
}

func clientCertSHA(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	sum := sha256.Sum256(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

type agentConfig struct {
	Exit   ExitNode `json:"exit"`
	Rules  []Rule   `json:"rules"`
	Groups []Group  `json:"groups"`
}

func (a *API) handleAgentConfig(w http.ResponseWriter, r *http.Request) {
	az, ok := a.store.AgentByCertSHA(clientCertSHA(r))
	if !ok {
		writeErr(w, http.StatusUnauthorized, "agent certificate required")
		return
	}
	exit, ok := a.store.ExitByID(az.ExitID)
	if !ok || !exit.Enabled {
		writeErr(w, http.StatusForbidden, "exit is disabled")
		return
	}
	rules := a.store.RulesView()
	groups := a.store.GroupsView()
	outRules := make([]Rule, 0, len(rules))
	outGroups := make([]Group, 0, len(groups))
	for _, rule := range rules {
		if rule.Enabled && rule.ExitNodeID == az.ExitID && (rule.Action == "exit" || rule.Action == "l4") {
			outRules = append(outRules, rule)
		}
	}
	for _, g := range groups {
		if !g.Enabled {
			continue
		}
		found := false
		for _, id := range g.ExitIDs {
			if id == az.ExitID {
				found = true
				break
			}
		}
		if found {
			outGroups = append(outGroups, g)
		}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, _ = a.store.SetExitHeartbeat(az.ExitID, now)
	_, _ = a.store.TouchAgent(az.ID, "")
	writeJSON(w, http.StatusOK, agentConfig{Exit: exit, Rules: outRules, Groups: outGroups})
}

func (a *API) handleAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	az, ok := a.store.AgentByCertSHA(clientCertSHA(r))
	if !ok {
		writeErr(w, http.StatusUnauthorized, "agent certificate required")
		return
	}
	var in struct {
		Version string `json:"version"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in)
	now := time.Now().UTC().Format(time.RFC3339)
	_, _ = a.store.SetExitHeartbeat(az.ExitID, now)
	_, _ = a.store.TouchAgent(az.ID, in.Version)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) handleListExits(w http.ResponseWriter, r *http.Request, _ User) {
	exits := a.store.ExitsView()
	out := make([]exitNodeView, 0, len(exits))
	for _, n := range exits {
		out = append(out, a.exitView(n))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handleCreateExit(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin && u.Role != RoleOperator {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	var in struct {
		Name     string `json:"name"`
		Address  string `json:"address"`
		Priority int    `json:"priority"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	n, err := a.store.AddExitNode(in.Name, in.Address, in.Priority)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, a.exitView(n))
}

func (a *API) handleToggleExit(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin && u.Role != RoleOperator {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &in); err != nil || in.Enabled == nil {
		writeErr(w, http.StatusBadRequest, "enabled is required")
		return
	}
	n, err := a.store.SetExitEnabled(r.PathValue("id"), *in.Enabled)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, a.exitView(n))
}

func (a *API) handleDeleteExit(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin && u.Role != RoleOperator {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	if err := a.store.DeleteExit(r.PathValue("id")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) handleListNodes(w http.ResponseWriter, r *http.Request, _ User) {
	writeJSON(w, http.StatusOK, a.store.NodesView())
}

func (a *API) handleCreateNode(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin && u.Role != RoleOperator {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	var in struct {
		Name     string `json:"name"`
		URL      string `json:"url"`
		Priority int    `json:"priority"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	n, err := a.store.AddNode(in.Name, in.URL, in.Priority)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, n)
}

func (a *API) handleToggleNode(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin && u.Role != RoleOperator {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &in); err != nil || in.Enabled == nil {
		writeErr(w, http.StatusBadRequest, "enabled is required")
		return
	}
	n, err := a.store.SetNodeEnabled(r.PathValue("id"), *in.Enabled)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, n)
}

func (a *API) handleDeleteNode(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin && u.Role != RoleOperator {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	if err := a.store.DeleteNode(r.PathValue("id")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) handleEnrollTOTP(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	usr, ok := a.store.UserByID(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "device-dns",
		AccountName: usr.Username,
		Period:      30,
		Digits:      6,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not generate TOTP secret")
		return
	}
	if err := a.store.SetMFA(usr.ID, key.Secret()); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save TOTP secret")
		return
	}
	img, err := key.Image(256, 256)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not generate QR image")
		return
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not encode QR image")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":    key.Secret(),
		"url":       key.URL(),
		"image":     "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()),
		"algorithm": "SHA1",
		"digits":    6,
		"period":    30,
	})
}

func (a *API) handleDisableTOTP(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	if _, ok := a.store.UserByID(r.PathValue("id")); !ok {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	if err := a.store.ClearMFA(r.PathValue("id")); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) handleAcmeRenew(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	acmeMu.RLock()
	cm := acmeConfig
	domains := append([]string(nil), acmeDomains...)
	acmeMu.RUnlock()
	if cm == nil || len(domains) == 0 {
		writeErr(w, http.StatusServiceUnavailable, "ACME is not configured")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	if err := cm.ManageSync(ctx, domains); err != nil {
		writeErr(w, http.StatusBadGateway, "ACME renewal failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "domains": domains})
}

func (a *API) handleLogs(w http.ResponseWriter, r *http.Request, _ User) {
	limit := 200
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	logs := a.store.RecentLogs(limit, r.URL.Query().Get("device"), r.URL.Query().Get("action"))
	writeJSON(w, http.StatusOK, logs)
}

func (a *API) handleListUsers(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	writeJSON(w, http.StatusOK, a.publicUsers())
}

func (a *API) handleCreateUser(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	usr, err := a.store.CreateUser(in.Username, in.Password, in.Role)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, userView{ID: usr.ID, Username: usr.Username, Role: usr.Role, Active: usr.Active, Created: usr.Created})
}

func (a *API) handleUpdateUser(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	var in struct {
		Active *bool   `json:"active"`
		Role   *string `json:"role"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if in.Active == nil && in.Role == nil {
		writeErr(w, http.StatusBadRequest, "active or role is required")
		return
	}
	cur, ok := a.store.UserByID(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	role := cur.Role
	if in.Role != nil {
		role = *in.Role
	}
	active := cur.Active
	if in.Active != nil {
		active = *in.Active
	}
	if err := a.store.SetUser(r.PathValue("id"), role, active); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) handleDeleteUser(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	if err := a.store.DeleteUser(r.PathValue("id")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) handleResetPassword(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != RoleAdmin {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := a.store.ResetUserPassword(r.PathValue("id"), in.Password); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	a.revokeSessionsForUser(r.PathValue("id"))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", a.handleLogin)
	mux.HandleFunc("POST /api/logout", a.handleLogout)
	mux.Handle("GET /api/health", http.HandlerFunc(a.handleHealth))
	mux.Handle("GET /api/version", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleVersion))

	mux.Handle("GET /api/me", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleMe))
	mux.Handle("GET /api/summary", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleSummary))
	mux.Handle("GET /api/devices", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleListDevices))
	mux.Handle("POST /api/devices", a.require(RoleOperator, RoleAdmin)(a.handleCreateDevice))
	mux.Handle("PATCH /api/devices/{id}", a.require(RoleOperator, RoleAdmin)(a.handleUpdateDevice))
	mux.Handle("POST /api/devices/{id}/rotate", a.require(RoleOperator, RoleAdmin)(a.handleRotateDevice))
	mux.Handle("POST /api/devices/{id}/certificate", a.require(RoleAdmin)(a.handleIssueCertificate))
	mux.Handle("DELETE /api/devices/{id}", a.require(RoleOperator, RoleAdmin)(a.handleDeleteDevice))

	mux.Handle("GET /api/rules", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleListRules))
	mux.Handle("POST /api/rules", a.require(RoleOperator, RoleAdmin)(a.handleCreateRule))
	mux.Handle("PATCH /api/rules/{id}", a.require(RoleOperator, RoleAdmin)(a.handleToggleRule))
	mux.Handle("DELETE /api/rules/{id}", a.require(RoleOperator, RoleAdmin)(a.handleDeleteRule))

	mux.Handle("GET /api/logs", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleLogs))
	mux.HandleFunc("GET /api/openapi.yaml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		w.Write(openapiYAML)
	})
	mux.Handle("GET /api/nodes", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleListNodes))
	mux.Handle("POST /api/nodes", a.require(RoleOperator, RoleAdmin)(a.handleCreateNode))
	mux.Handle("PATCH /api/nodes/{id}", a.require(RoleOperator, RoleAdmin)(a.handleToggleNode))
	mux.Handle("DELETE /api/nodes/{id}", a.require(RoleOperator, RoleAdmin)(a.handleDeleteNode))
	mux.Handle("GET /api/exits", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleListExits))
	mux.Handle("POST /api/exits", a.require(RoleOperator, RoleAdmin)(a.handleCreateExit))
	mux.Handle("PATCH /api/exits/{id}", a.require(RoleOperator, RoleAdmin)(a.handleToggleExit))
	mux.Handle("DELETE /api/exits/{id}", a.require(RoleOperator, RoleAdmin)(a.handleDeleteExit))
	mux.Handle("GET /api/groups", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleListGroups))
	mux.Handle("POST /api/groups", a.require(RoleOperator, RoleAdmin)(a.handleCreateGroup))
	mux.Handle("PATCH /api/groups/{id}", a.require(RoleOperator, RoleAdmin)(a.handleUpdateGroup))
	mux.Handle("DELETE /api/groups/{id}", a.require(RoleOperator, RoleAdmin)(a.handleDeleteGroup))
	mux.Handle("GET /api/groups/{id}", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleGetGroup))
	mux.Handle("GET /api/v2/groups", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleListGroups))
	mux.Handle("GET /api/v2/groups/{id}", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleGetGroup))
	mux.Handle("POST /api/v2/groups", a.require(RoleOperator, RoleAdmin)(a.handleCreateGroup))
	mux.Handle("PATCH /api/v2/groups/{id}", a.require(RoleOperator, RoleAdmin)(a.handleUpdateGroup))
	mux.Handle("DELETE /api/v2/groups/{id}", a.require(RoleOperator, RoleAdmin)(a.handleDeleteGroup))
	mux.Handle("GET /api/v2/exits", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleListExits))
	mux.Handle("GET /api/v2/rules", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleListRules))
	mux.Handle("GET /api/v2/devices", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleListDevices))
	mux.Handle("GET /api/v2/summary", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleV2Summary))

	mux.Handle("GET /api/agents", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleListAgents))
	mux.Handle("POST /api/agents", a.require(RoleOperator, RoleAdmin)(a.handleCreateAgent))
	mux.Handle("GET /api/agents/{id}", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleGetAgent))
	mux.Handle("PATCH /api/agents/{id}", a.require(RoleOperator, RoleAdmin)(a.handleToggleAgent))
	mux.Handle("DELETE /api/agents/{id}", a.require(RoleOperator, RoleAdmin)(a.handleDeleteAgent))
	mux.Handle("POST /api/agents/{id}/certificate", a.require(RoleAdmin)(a.handleIssueAgentCertificate))
	mux.Handle("GET /api/v2/agents", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleListAgents))
	mux.Handle("GET /api/v2/settings", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleGetSettings))
	mux.Handle("GET /api/v2/logs", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleLogs))
	mux.Handle("GET /api/v2/version", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleVersion))

	mux.Handle("POST /api/acme/renew", a.require(RoleAdmin)(a.handleAcmeRenew))
	mux.Handle("GET /api/settings", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleGetSettings))
	mux.Handle("PATCH /api/settings", a.require(RoleOperator, RoleAdmin)(a.handleUpdateSettings))
	mux.Handle("GET /api/users", a.require(RoleAdmin)(a.handleListUsers))
	mux.Handle("POST /api/users", a.require(RoleAdmin)(a.handleCreateUser))
	mux.Handle("PATCH /api/users/{id}", a.require(RoleAdmin)(a.handleUpdateUser))
	mux.Handle("DELETE /api/users/{id}", a.require(RoleAdmin)(a.handleDeleteUser))
	mux.Handle("POST /api/users/{id}/password", a.require(RoleAdmin)(a.handleResetPassword))
	mux.Handle("POST /api/users/{id}/totp", a.require(RoleAdmin)(a.handleEnrollTOTP))
	mux.Handle("DELETE /api/users/{id}/totp", a.require(RoleAdmin)(a.handleDisableTOTP))

	mux.Handle("/", http.FileServer(http.FS(webFiles())))
	return mux
}
