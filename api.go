package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type session struct {
	userID string
	exp    time.Time
}

type API struct {
	store          *Store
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
	_, loopback4, _ := net.ParseCIDR("127.0.0.0/8")
	_, loopback6, _ := net.ParseCIDR("::1/128")
	return &API{
		store:          store,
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
	ID         string `json:"id"`
	Scope      string `json:"scope"`
	DeviceID   string `json:"device_id,omitempty"`
	DeviceName string `json:"device_name,omitempty"`
	Action     string `json:"action"`
	Pattern    string `json:"pattern"`
	Enabled    bool   `json:"enabled"`
	Priority   int    `json:"priority"`
	Created    string `json:"created"`
	Note       string `json:"note,omitempty"`
}

type userView struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	Role      string `json:"role"`
	Active    bool   `json:"active"`
	Created   string `json:"created"`
	LastLogin string `json:"last_login,omitempty"`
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
		Created: r.Created, Note: r.Note,
	}
	if r.Scope == "device" {
		for _, d := range devices {
			if d.ID == r.DeviceID {
				v.DeviceName = d.Name
				break
			}
		}
	}
	return v
}

func (a *API) publicUsers() []userView {
	users := a.store.UsersView()
	out := make([]userView, 0, len(users))
	for _, u := range users {
		out = append(out, userView{
			ID: u.ID, Username: u.Username, Role: u.Role, Active: u.Active,
			Created: u.Created, LastLogin: u.LastLogin,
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
	u, ok := a.store.Authenticate(in.Username, in.Password)
	if !ok {
		a.login.fail(keys...)
		writeErr(w, http.StatusUnauthorized, "invalid username or password")
		return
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
		"version": 2,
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
		Scope    string `json:"scope"`
		DeviceID string `json:"device_id"`
		Action   string `json:"action"`
		Pattern  string `json:"pattern"`
		Note     string `json:"note"`
		Priority int    `json:"priority"`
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
	rule, err := a.store.AddRule(in.Scope, in.DeviceID, in.Action, in.Pattern, in.Note, in.Priority)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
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
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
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

	mux.Handle("GET /api/me", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleMe))
	mux.Handle("GET /api/summary", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleSummary))
	mux.Handle("GET /api/devices", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleListDevices))
	mux.Handle("POST /api/devices", a.require(RoleOperator, RoleAdmin)(a.handleCreateDevice))
	mux.Handle("PATCH /api/devices/{id}", a.require(RoleOperator, RoleAdmin)(a.handleUpdateDevice))
	mux.Handle("POST /api/devices/{id}/rotate", a.require(RoleOperator, RoleAdmin)(a.handleRotateDevice))
	mux.Handle("DELETE /api/devices/{id}", a.require(RoleOperator, RoleAdmin)(a.handleDeleteDevice))

	mux.Handle("GET /api/rules", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleListRules))
	mux.Handle("POST /api/rules", a.require(RoleOperator, RoleAdmin)(a.handleCreateRule))
	mux.Handle("PATCH /api/rules/{id}", a.require(RoleOperator, RoleAdmin)(a.handleToggleRule))
	mux.Handle("DELETE /api/rules/{id}", a.require(RoleOperator, RoleAdmin)(a.handleDeleteRule))

	mux.Handle("GET /api/logs", a.require(RoleViewer, RoleOperator, RoleAdmin)(a.handleLogs))
	mux.Handle("GET /api/users", a.require(RoleAdmin)(a.handleListUsers))
	mux.Handle("POST /api/users", a.require(RoleAdmin)(a.handleCreateUser))
	mux.Handle("PATCH /api/users/{id}", a.require(RoleAdmin)(a.handleUpdateUser))
	mux.Handle("DELETE /api/users/{id}", a.require(RoleAdmin)(a.handleDeleteUser))
	mux.Handle("POST /api/users/{id}/password", a.require(RoleAdmin)(a.handleResetPassword))

	mux.Handle("/", http.FileServer(http.FS(webFiles())))
	return mux
}
