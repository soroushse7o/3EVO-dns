package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	RoleAdmin    = "admin"
	RoleOperator = "operator"
	RoleViewer   = "viewer"
)

type User struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	PassHash  string `json:"pass_hash"`
	Role      string `json:"role"`
	Active    bool   `json:"active"`
	Created   string `json:"created"`
	LastLogin string `json:"last_login,omitempty"`
}

type Device struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Platform   string `json:"platform,omitempty"`
	TokenHash  string `json:"token_hash"`
	CertSHA256 string `json:"cert_sha256,omitempty"`
	Enabled    bool   `json:"enabled"`
	Created    string `json:"created"`
	LastSeen   string `json:"last_seen,omitempty"`
	Queries    int64  `json:"queries"`
	Blocked    int64  `json:"blocked"`
}

type Rule struct {
	ID            string `json:"id"`
	Scope         string `json:"scope"` // global | device
	DeviceID      string `json:"device_id,omitempty"`
	Action        string `json:"action"` // allow | block | proxy | exit | l4
	Pattern       string `json:"pattern"`
	NodeID        string `json:"node_id,omitempty"`
	ExitNodeID    string `json:"exit_node_id,omitempty"`
	L4Protocol    string `json:"l4_protocol,omitempty"`    // tcp | udp
	L4Destination string `json:"l4_destination,omitempty"` // host:port
	L4Port        int    `json:"l4_port,omitempty"`
	Enabled       bool   `json:"enabled"`
	Priority      int    `json:"priority"`
	Created       string `json:"created"`
	Note          string `json:"note,omitempty"`
}

type Node struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	URL      string `json:"url"` // DoH endpoint, e.g. https://node.example.com/dns-query
	Enabled  bool   `json:"enabled"`
	Priority int    `json:"priority"`
	Created  string `json:"created"`
}

// ExitNode is a separate network exit for SmartDNS rules. The DNS server
// returns Address for matching domains; the exit terminates nothing and relays
// the original TLS ClientHello/SNI to the real destination on 443.
type ExitNode struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Address  string `json:"address"` // IPv4/IPv6 literal; clients connect to 443/80
	Enabled  bool   `json:"enabled"`
	Priority int    `json:"priority"`
	Created  string `json:"created"`
	LastSeen string `json:"last_seen,omitempty"`
}

// Group is a selector-based policy bucket: domain/wildcard/regex/geosite
// patterns map to one or more exit nodes. Rules remain explicit; groups are a
// convenience layer for many domains sharing an exit/policy.
type Group struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Pattern       string   `json:"pattern,omitempty"`
	Regex         string   `json:"regex,omitempty"`
	Geosite       string   `json:"geosite,omitempty"` // comma-separated domain patterns
	ExitIDs       []string `json:"exit_ids"`
	L4Protocol    string   `json:"l4_protocol,omitempty"`
	L4Destination string   `json:"l4_destination,omitempty"`
	L4Port        int      `json:"l4_port,omitempty"`
	Enabled       bool     `json:"enabled"`
	Priority      int      `json:"priority"`
	Created       string   `json:"created"`
	Note          string   `json:"note,omitempty"`
}

// ExitAgent is an mTLS client instance that runs SNI/L4 forwarding on an exit
// host. The panel maps the client certificate SPKI hash to the agent; the
// agent receives its assigned rules/groups and reports heartbeats.
type ExitAgent struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	ExitID     string `json:"exit_id"`
	CertSHA256 string `json:"cert_sha256,omitempty"`
	Enabled    bool   `json:"enabled"`
	LastSeen   string `json:"last_seen,omitempty"`
	Version    string `json:"version,omitempty"`
	Created    string `json:"created"`
}

type MFA struct {
	UserID   string `json:"user_id"`
	Secret   string `json:"secret"`
	LastStep int64  `json:"last_step,omitempty"`
}

type LogEntry struct {
	TS          string `json:"ts"`
	DeviceID    string `json:"device_id,omitempty"`
	Device      string `json:"device"`
	Domain      string `json:"domain"`
	QType       string `json:"qtype"`
	Action      string `json:"action"`
	Upstream    string `json:"upstream,omitempty"`
	RuleID      string `json:"rule_id,omitempty"`
	RulePattern string `json:"rule_pattern,omitempty"`
}

type BlockEntry struct {
	ID      string `json:"id"`
	Pattern string `json:"pattern"`
	Created string `json:"created"`
}

type Data struct {
	Version         int            `json:"version"`
	AdminHash       string         `json:"admin_hash,omitempty"` // legacy single-admin password
	Users           []User         `json:"users"`
	Devices         []Device       `json:"devices"`
	Rules           []Rule         `json:"rules"`
	Nodes           []Node         `json:"nodes,omitempty"`
	Exits           []ExitNode     `json:"exits,omitempty"`
	Groups          []Group        `json:"groups,omitempty"`
	Agents          []ExitAgent    `json:"agents,omitempty"`
	DefaultAction   string         `json:"default_action,omitempty"`
	MFA             map[string]MFA `json:"mfa,omitempty"`
	Logs            []LogEntry     `json:"logs"`
	LegacyBlocklist []BlockEntry   `json:"blocklist,omitempty"`
}

type Store struct {
	mu   sync.RWMutex
	path string
	data Data
}

func OpenStore(path string) (*Store, error) {
	s := &Store{path: path, data: Data{Version: 7, DefaultAction: "allow"}}
	b, err := os.ReadFile(path)
	if err == nil {
		if len(bytes.TrimSpace(b)) == 0 {
			s.data = Data{Version: 7, DefaultAction: "allow"}
		} else if err := json.Unmarshal(b, &s.data); err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if s.data.Users == nil {
		s.data.Users = []User{}
	}
	if s.data.Devices == nil {
		s.data.Devices = []Device{}
	}
	if s.data.Rules == nil {
		s.data.Rules = []Rule{}
	}
	if s.data.Nodes == nil {
		s.data.Nodes = []Node{}
	}
	if s.data.Exits == nil {
		s.data.Exits = []ExitNode{}
	}
	if s.data.Groups == nil {
		s.data.Groups = []Group{}
	}
	if s.data.Agents == nil {
		s.data.Agents = []ExitAgent{}
	}
	if s.data.DefaultAction != "allow" && s.data.DefaultAction != "block" {
		s.data.DefaultAction = "allow"
	}
	if s.data.MFA == nil {
		s.data.MFA = map[string]MFA{}
	}
	if s.data.Logs == nil {
		s.data.Logs = []LogEntry{}
	}
	if s.data.Version < 2 && len(s.data.Rules) == 0 && len(s.data.LegacyBlocklist) > 0 {
		for _, b := range s.data.LegacyBlocklist {
			s.data.Rules = append(s.data.Rules, Rule{
				ID:      randomID(16),
				Scope:   "global",
				Action:  "block",
				Pattern: strings.ToLower(b.Pattern),
				Enabled: true,
				Created: b.Created,
				Note:    "migrated from blocklist",
			})
		}
		s.data.LegacyBlocklist = nil
	}
	s.data.Version = 7
	return s, nil
}

func (s *Store) lockedSave() error {
	b, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(s.path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	// Best-effort directory fsync so the rename is durable after a crash.
	if dir := filepath.Dir(s.path); dir != "" && dir != "." {
		if d, err := os.Open(dir); err == nil {
			_ = d.Sync()
			_ = d.Close()
		}
	}
	return nil
}

func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lockedSave()
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func randomID(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func randomPassword(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)[:16]
}

func validRole(role string) bool {
	return role == RoleAdmin || role == RoleOperator || role == RoleViewer
}

func validUsername(name string) bool {
	if len(name) < 3 || len(name) > 64 {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

// EnsureAdmin creates the first admin user. If a legacy admin hash exists and
// no password is supplied, that hash is reused; otherwise password is hashed.
func (s *Store) EnsureAdmin(password string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hasActiveAdminLocked() {
		return nil
	}
	hash := s.data.AdminHash
	if password != "" {
		if len(password) < 8 {
			return fmt.Errorf("admin password must be at least 8 characters")
		}
		h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		hash = string(h)
		s.data.AdminHash = hash
	}
	if hash == "" {
		if password == "" {
			return fmt.Errorf("no active admin and no password supplied")
		}
		return fmt.Errorf("admin password is required")
	}
	for i := range s.data.Users {
		if s.data.Users[i].Role == RoleAdmin {
			s.data.Users[i].PassHash = hash
			s.data.Users[i].Active = true
			return s.lockedSave()
		}
	}
	s.data.Users = append(s.data.Users, User{
		ID:       randomID(16),
		Username: "admin",
		PassHash: hash,
		Role:     RoleAdmin,
		Active:   true,
		Created:  time.Now().UTC().Format(time.RFC3339),
	})
	return s.lockedSave()
}

func (s *Store) hasActiveAdminLocked() bool {
	for _, u := range s.data.Users {
		if u.Role == RoleAdmin && u.Active {
			return true
		}
	}
	return false
}

func (s *Store) CreateUser(username, password, role string) (User, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	if !validUsername(username) {
		return User{}, fmt.Errorf("username must be 3-64 chars: a-z, 0-9, dot, dash, underscore")
	}
	if !validRole(role) {
		return User{}, fmt.Errorf("role must be admin, operator or viewer")
	}
	if len(password) < 8 {
		return User{}, fmt.Errorf("password must be at least 8 characters")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return User{}, err
	}
	u := User{
		ID:       randomID(16),
		Username: username,
		PassHash: string(hash),
		Role:     role,
		Active:   true,
		Created:  time.Now().UTC().Format(time.RFC3339),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.data.Users {
		if x.Username == username {
			return User{}, fmt.Errorf("username already exists")
		}
	}
	s.data.Users = append(s.data.Users, u)
	if err := s.lockedSave(); err != nil {
		return User{}, err
	}
	return u, nil
}

func (s *Store) Authenticate(username, password string) (User, bool) {
	username = strings.ToLower(strings.TrimSpace(username))
	if username == "" || password == "" {
		return User{}, false
	}
	s.mu.RLock()
	var found *User
	for i := range s.data.Users {
		if s.data.Users[i].Username == username && s.data.Users[i].Active {
			u := s.data.Users[i]
			found = &u
			break
		}
	}
	s.mu.RUnlock()
	if found == nil {
		return User{}, false
	}
	if bcrypt.CompareHashAndPassword([]byte(found.PassHash), []byte(password)) != nil {
		return User{}, false
	}
	s.mu.Lock()
	for i := range s.data.Users {
		if s.data.Users[i].ID == found.ID {
			s.data.Users[i].LastLogin = time.Now().UTC().Format(time.RFC3339)
		}
	}
	_ = s.lockedSave()
	s.mu.Unlock()
	return *found, true
}

func (s *Store) UsersView() []User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]User, len(s.data.Users))
	copy(out, s.data.Users)
	return out
}

func (s *Store) UserByID(id string) (User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.data.Users {
		if u.ID == id {
			return u, true
		}
	}
	return User{}, false
}

func (s *Store) UserByUsername(username string) (User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.data.Users {
		if strings.EqualFold(u.Username, username) {
			return u, true
		}
	}
	return User{}, false
}

func (s *Store) SetUser(id, role string, active bool) error {
	if !validRole(role) {
		return fmt.Errorf("invalid role")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.data.Users {
		if s.data.Users[i].ID != id {
			continue
		}
		if !active && s.data.Users[i].Role == RoleAdmin {
			admins := 0
			for _, x := range s.data.Users {
				if x.Role == RoleAdmin && x.Active {
					admins++
				}
			}
			if admins <= 1 {
				return fmt.Errorf("cannot disable the last active admin")
			}
		}
		if role != RoleAdmin && s.data.Users[i].Role == RoleAdmin {
			admins := 0
			for _, x := range s.data.Users {
				if x.Role == RoleAdmin && x.Active && x.ID != id {
					admins++
				}
			}
			if admins == 0 {
				return fmt.Errorf("cannot demote the last active admin")
			}
		}
		s.data.Users[i].Role = role
		s.data.Users[i].Active = active
		return s.lockedSave()
	}
	return fmt.Errorf("user not found")
}

func (s *Store) DeleteUser(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i := range s.data.Users {
		if s.data.Users[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("user not found")
	}
	if s.data.Users[idx].Role == RoleAdmin && s.data.Users[idx].Active {
		admins := 0
		for _, x := range s.data.Users {
			if x.Role == RoleAdmin && x.Active {
				admins++
			}
		}
		if admins <= 1 {
			return fmt.Errorf("cannot delete the last active admin")
		}
	}
	s.data.Users = append(s.data.Users[:idx], s.data.Users[idx+1:]...)
	return s.lockedSave()
}

func (s *Store) ResetUserPassword(id, password string) error {
	if len(password) < 8 {
		return fmt.Errorf("password must be at least 8 characters")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.data.Users {
		if s.data.Users[i].ID == id {
			s.data.Users[i].PassHash = string(hash)
			return s.lockedSave()
		}
	}
	return fmt.Errorf("user not found")
}

func normalizePlatform(input string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(input))
	switch p {
	case "", "other":
		return "other", nil
	case "ios", "iphone", "ipad":
		return "ios", nil
	case "android":
		return "android", nil
	case "linux":
		return "linux", nil
	case "windows", "win":
		return "windows", nil
	default:
		return "", fmt.Errorf("platform must be one of: ios, android, linux, windows, other")
	}
}

func platformOf(d Device) string {
	if d.Platform == "" {
		return "other"
	}
	return d.Platform
}

func (s *Store) AddDevice(name string) (Device, string, error) {
	return s.AddDeviceWithPlatform(name, "")
}

func (s *Store) DeviceByID(id string) (Device, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, d := range s.data.Devices {
		if d.ID == id {
			return d, true
		}
	}
	return Device{}, false
}

func (s *Store) DeviceByCertSHA(sha string) (Device, bool) {
	sha = normalizeCertSHA256(sha)
	if sha == "" {
		return Device{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, d := range s.data.Devices {
		if normalizeCertSHA256(d.CertSHA256) == sha {
			return d, true
		}
	}
	return Device{}, false
}

func (s *Store) AddDeviceWithPlatform(name, platform string) (Device, string, error) {
	p, err := normalizePlatform(platform)
	if err != nil {
		return Device{}, "", err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "device"
	}
	if len(name) > 80 {
		return Device{}, "", fmt.Errorf("device name is too long")
	}
	token, err := randomToken()
	if err != nil {
		return Device{}, "", err
	}
	d := Device{
		ID:        randomID(16),
		Name:      name,
		Platform:  p,
		TokenHash: hashToken(token),
		Enabled:   true,
		Created:   time.Now().UTC().Format(time.RFC3339),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Devices = append(s.data.Devices, d)
	if err := s.lockedSave(); err != nil {
		return Device{}, "", err
	}
	return d, token, nil
}

func (s *Store) DeviceByToken(token string) (Device, bool) {
	if token == "" {
		return Device{}, false
	}
	h := hashToken(token)
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, d := range s.data.Devices {
		if subtle.ConstantTimeCompare([]byte(d.TokenHash), []byte(h)) == 1 {
			return d, true
		}
	}
	return Device{}, false
}

func (s *Store) DeviceByBasic(username, password string) (Device, bool) {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return Device{}, false
	}
	h := hashToken(password)
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, d := range s.data.Devices {
		if d.ID == username && subtle.ConstantTimeCompare([]byte(d.TokenHash), []byte(h)) == 1 {
			return d, true
		}
	}
	return Device{}, false
}

func (s *Store) getDevice(id string) (Device, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, d := range s.data.Devices {
		if d.ID == id {
			return d, true
		}
	}
	return Device{}, false
}

func (s *Store) DevicesView() []Device {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Device, len(s.data.Devices))
	copy(out, s.data.Devices)
	return out
}

func (s *Store) RotateToken(id string) (Device, string, error) {
	token, err := randomToken()
	if err != nil {
		return Device{}, "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.data.Devices {
		if s.data.Devices[i].ID == id {
			s.data.Devices[i].TokenHash = hashToken(token)
			if err := s.lockedSave(); err != nil {
				return Device{}, "", err
			}
			return s.data.Devices[i], token, nil
		}
	}
	return Device{}, "", fmt.Errorf("device not found")
}

func (s *Store) UpdateDevice(id string, name string, enabled *bool) (Device, error) {
	return s.UpdateDeviceFull(id, name, enabled, nil)
}

func (s *Store) SetDeviceCert(id, certSHA256 string) (Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.data.Devices {
		if s.data.Devices[i].ID == id {
			s.data.Devices[i].CertSHA256 = strings.ToLower(strings.TrimSpace(certSHA256))
			if err := s.lockedSave(); err != nil {
				return Device{}, err
			}
			return s.data.Devices[i], nil
		}
	}
	return Device{}, fmt.Errorf("device not found")
}

func (s *Store) UpdateDeviceFull(id string, name string, enabled *bool, platform *string) (Device, error) {
	var p string
	if platform != nil {
		var err error
		p, err = normalizePlatform(*platform)
		if err != nil {
			return Device{}, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.data.Devices {
		if s.data.Devices[i].ID == id {
			if name != "" {
				s.data.Devices[i].Name = name
			}
			if enabled != nil {
				s.data.Devices[i].Enabled = *enabled
			}
			if platform != nil {
				s.data.Devices[i].Platform = p
			}
			if err := s.lockedSave(); err != nil {
				return Device{}, err
			}
			return s.data.Devices[i], nil
		}
	}
	return Device{}, fmt.Errorf("device not found")
}

func (s *Store) DeleteDevice(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	devices := make([]Device, 0, len(s.data.Devices))
	found := false
	for _, d := range s.data.Devices {
		if d.ID == id {
			found = true
			continue
		}
		devices = append(devices, d)
	}
	if !found {
		return fmt.Errorf("device not found")
	}

	rules := make([]Rule, 0, len(s.data.Rules))
	for _, r := range s.data.Rules {
		if r.Scope == "device" && r.DeviceID == id {
			continue
		}
		rules = append(rules, r)
	}

	s.data.Devices = devices
	s.data.Rules = rules
	return s.lockedSave()
}

func (s *Store) AddRule(scope, deviceID, action, pattern, note string, priority int) (Rule, error) {
	return s.AddRuleFullEx(scope, deviceID, action, pattern, "", "", note, priority)
}

func (s *Store) AddRuleFull(scope, deviceID, action, pattern, nodeID, note string, priority int) (Rule, error) {
	return s.AddRuleFullEx(scope, deviceID, action, pattern, nodeID, "", note, priority)
}

// AddRuleFullEx adds a rule. exitNodeID is required for action=exit and must
// be empty for other actions; nodeID is required for action=proxy.
func (s *Store) AddRuleFullEx(scope, deviceID, action, pattern, nodeID, exitNodeID, note string, priority int) (Rule, error) {
	return s.addRule(scope, deviceID, action, pattern, nodeID, exitNodeID, note, priority, "", "", 0)
}

// AddL4Rule adds a TCP/UDP relay rule. The DNS answer is the exit IP; clients
// must use the rule's L4Port on that exit. One rule = one exit port/destination.
func (s *Store) AddL4Rule(scope, deviceID, pattern, exitNodeID, l4Protocol, l4Destination string, l4Port, priority int) (Rule, error) {
	return s.addRule(scope, deviceID, "l4", pattern, "", exitNodeID, "", priority, l4Protocol, l4Destination, l4Port)
}

func (s *Store) addRule(scope, deviceID, action, pattern, nodeID, exitNodeID, note string, priority int, l4Protocol, l4Destination string, l4Port int) (Rule, error) {
	scope = strings.ToLower(strings.TrimSpace(scope))
	action = strings.ToLower(strings.TrimSpace(action))
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	l4Protocol = strings.ToLower(strings.TrimSpace(l4Protocol))
	l4Destination = strings.TrimSpace(l4Destination)
	if scope != "global" && scope != "device" {
		return Rule{}, fmt.Errorf("scope must be global or device")
	}
	if scope == "device" && deviceID == "" {
		return Rule{}, fmt.Errorf("device_id is required for device rules")
	}
	if scope == "global" {
		deviceID = ""
	}
	if action != "allow" && action != "block" && action != "proxy" && action != "exit" && action != "l4" {
		return Rule{}, fmt.Errorf("action must be allow, block, proxy, exit or l4")
	}
	if action == "proxy" && nodeID == "" {
		return Rule{}, fmt.Errorf("node_id is required for proxy rules")
	}
	if action == "exit" && exitNodeID == "" {
		return Rule{}, fmt.Errorf("exit_node_id is required for exit rules")
	}
	if action == "l4" && exitNodeID == "" {
		return Rule{}, fmt.Errorf("exit_node_id is required for l4 rules")
	}
	if action != "proxy" && nodeID != "" {
		return Rule{}, fmt.Errorf("node_id is only allowed for proxy rules")
	}
	if action != "exit" && action != "l4" && exitNodeID != "" {
		return Rule{}, fmt.Errorf("exit_node_id is only allowed for exit/l4 rules")
	}
	if action != "l4" && (l4Protocol != "" || l4Destination != "" || l4Port != 0) {
		return Rule{}, fmt.Errorf("l4 fields are only allowed for l4 rules")
	}
	if action == "exit" || action == "l4" {
		if _, ok := s.ExitByID(exitNodeID); !ok {
			return Rule{}, fmt.Errorf("exit node not found")
		}
	}
	if action == "l4" {
		if l4Protocol != "tcp" && l4Protocol != "udp" {
			return Rule{}, fmt.Errorf("l4_protocol must be tcp or udp")
		}
		if _, _, err := net.SplitHostPort(l4Destination); err != nil {
			return Rule{}, fmt.Errorf("l4_destination must be host:port")
		}
		if l4Port < 1 || l4Port > 65535 {
			return Rule{}, fmt.Errorf("l4_port must be 1-65535")
		}
	}
	if pattern == "" {
		return Rule{}, fmt.Errorf("pattern is empty")
	}
	if len(pattern) > 253 {
		return Rule{}, fmt.Errorf("pattern is too long")
	}
	normalized, err := normalizePattern(pattern)
	if err != nil {
		return Rule{}, err
	}
	pattern = normalized
	if len(pattern) > 253 {
		return Rule{}, fmt.Errorf("pattern is too long")
	}
	if priority < 0 || priority > 1000 {
		return Rule{}, fmt.Errorf("priority must be 0-1000")
	}
	r := Rule{
		ID:            randomID(16),
		Scope:         scope,
		DeviceID:      deviceID,
		Action:        action,
		Pattern:       pattern,
		NodeID:        nodeID,
		ExitNodeID:    exitNodeID,
		L4Protocol:    l4Protocol,
		L4Destination: l4Destination,
		L4Port:        l4Port,
		Enabled:       true,
		Priority:      priority,
		Created:       time.Now().UTC().Format(time.RFC3339),
		Note:          note,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if (action == "exit" || action == "l4") && !s.exitEnabledLocked(exitNodeID) {
		return Rule{}, fmt.Errorf("exit node is disabled")
	}
	for _, x := range s.data.Rules {
		if x.Scope == r.Scope && x.DeviceID == r.DeviceID && x.Action == r.Action && x.Pattern == r.Pattern && x.NodeID == r.NodeID && x.ExitNodeID == r.ExitNodeID && x.L4Protocol == r.L4Protocol && x.L4Destination == r.L4Destination && x.L4Port == r.L4Port {
			return Rule{}, fmt.Errorf("duplicate rule")
		}
	}
	s.data.Rules = append(s.data.Rules, r)
	if err := s.lockedSave(); err != nil {
		return Rule{}, err
	}
	return r, nil
}

func (s *Store) exitEnabledLocked(id string) bool {
	for _, n := range s.data.Exits {
		if n.ID == id {
			return n.Enabled
		}
	}
	return false
}

func (s *Store) RulesView() []Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Rule, len(s.data.Rules))
	copy(out, s.data.Rules)
	return out
}

func (s *Store) L4RulesView() []Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Rule, 0)
	for _, r := range s.data.Rules {
		if r.Action == "l4" {
			out = append(out, r)
		}
	}
	return out
}

func (s *Store) RuleByID(id string) (Rule, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, r := range s.data.Rules {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}

func (s *Store) AddNode(name, rawURL string, priority int) (Node, error) {
	name = strings.TrimSpace(name)
	rawURL = strings.TrimSpace(rawURL)
	if name == "" {
		return Node{}, fmt.Errorf("node name is required")
	}
	if len(name) > 120 {
		return Node{}, fmt.Errorf("node name is too long")
	}
	if !strings.HasPrefix(rawURL, "https://") && !strings.HasPrefix(rawURL, "http://") {
		return Node{}, fmt.Errorf("node URL must start with http:// or https://")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return Node{}, fmt.Errorf("invalid node URL")
	}
	if priority < 0 || priority > 1000 {
		return Node{}, fmt.Errorf("priority must be 0-1000")
	}
	n := Node{
		ID:       randomID(16),
		Name:     name,
		URL:      strings.TrimRight(rawURL, "/"),
		Enabled:  true,
		Priority: priority,
		Created:  time.Now().UTC().Format(time.RFC3339),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.data.Nodes {
		if x.URL == n.URL {
			return Node{}, fmt.Errorf("duplicate node URL")
		}
	}
	s.data.Nodes = append(s.data.Nodes, n)
	if err := s.lockedSave(); err != nil {
		return Node{}, err
	}
	return n, nil
}

func (s *Store) NodesView() []Node {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Node, len(s.data.Nodes))
	copy(out, s.data.Nodes)
	return out
}

func (s *Store) NodeByID(id string) (Node, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, n := range s.data.Nodes {
		if n.ID == id {
			return n, true
		}
	}
	return Node{}, false
}

func (s *Store) SetNodeEnabled(id string, enabled bool) (Node, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.data.Nodes {
		if s.data.Nodes[i].ID == id {
			s.data.Nodes[i].Enabled = enabled
			if err := s.lockedSave(); err != nil {
				return Node{}, err
			}
			return s.data.Nodes[i], nil
		}
	}
	return Node{}, fmt.Errorf("node not found")
}

func (s *Store) DeleteNode(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.data.Rules {
		if r.NodeID == id {
			return fmt.Errorf("node is referenced by a proxy rule")
		}
	}
	idx := -1
	for i, n := range s.data.Nodes {
		if n.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("node not found")
	}
	s.data.Nodes = append(s.data.Nodes[:idx], s.data.Nodes[idx+1:]...)
	return s.lockedSave()
}

func (s *Store) GetDefaultAction() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.data.DefaultAction == "block" {
		return "block"
	}
	return "allow"
}

func (s *Store) SetDefaultAction(action string) error {
	action = strings.ToLower(strings.TrimSpace(action))
	if action != "allow" && action != "block" {
		return fmt.Errorf("default action must be allow or block")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.DefaultAction = action
	return s.lockedSave()
}

func (s *Store) AddExitNode(name, address string, priority int) (ExitNode, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return ExitNode{}, fmt.Errorf("exit name is required")
	}
	if len(name) > 120 {
		return ExitNode{}, fmt.Errorf("exit name is too long")
	}
	ip := net.ParseIP(strings.TrimSpace(address))
	if ip == nil {
		return ExitNode{}, fmt.Errorf("exit address must be an IPv4/IPv6 literal")
	}
	if priority < 0 || priority > 1000 {
		return ExitNode{}, fmt.Errorf("priority must be 0-1000")
	}
	n := ExitNode{
		ID:       randomID(16),
		Name:     name,
		Address:  ip.String(),
		Enabled:  true,
		Priority: priority,
		Created:  time.Now().UTC().Format(time.RFC3339),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.data.Exits {
		if x.Address == n.Address {
			return ExitNode{}, fmt.Errorf("duplicate exit address")
		}
	}
	s.data.Exits = append(s.data.Exits, n)
	if err := s.lockedSave(); err != nil {
		return ExitNode{}, err
	}
	return n, nil
}

func (s *Store) ExitsView() []ExitNode {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ExitNode, len(s.data.Exits))
	copy(out, s.data.Exits)
	return out
}

func (s *Store) ExitByID(id string) (ExitNode, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, n := range s.data.Exits {
		if n.ID == id {
			return n, true
		}
	}
	return ExitNode{}, false
}

func (s *Store) SetExitEnabled(id string, enabled bool) (ExitNode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.data.Exits {
		if s.data.Exits[i].ID == id {
			s.data.Exits[i].Enabled = enabled
			if err := s.lockedSave(); err != nil {
				return ExitNode{}, err
			}
			return s.data.Exits[i], nil
		}
	}
	return ExitNode{}, fmt.Errorf("exit not found")
}

func (s *Store) SetExitHeartbeat(id string, lastSeen string) (ExitNode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.data.Exits {
		if s.data.Exits[i].ID == id {
			s.data.Exits[i].LastSeen = lastSeen
			if err := s.lockedSave(); err != nil {
				return ExitNode{}, err
			}
			return s.data.Exits[i], nil
		}
	}
	return ExitNode{}, fmt.Errorf("exit not found")
}

func (s *Store) exitHealthyLocked(e ExitNode) bool {
	if !e.Enabled {
		return false
	}
	if e.LastSeen == "" {
		// Legacy exits have no agent heartbeat; treat the explicit enabled flag
		// as health until an agent is attached.
		return true
	}
	t, err := time.Parse(time.RFC3339, e.LastSeen)
	if err != nil {
		return true
	}
	return time.Since(t) <= 90*time.Second
}

func (s *Store) DeleteExit(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.data.Rules {
		if r.ExitNodeID == id {
			return fmt.Errorf("exit is referenced by an exit rule")
		}
	}
	idx := -1
	for i, n := range s.data.Exits {
		if n.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("exit not found")
	}
	s.data.Exits = append(s.data.Exits[:idx], s.data.Exits[idx+1:]...)
	return s.lockedSave()
}

func (s *Store) GroupsView() []Group {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Group, len(s.data.Groups))
	copy(out, s.data.Groups)
	return out
}

func (s *Store) GroupByID(id string) (Group, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, g := range s.data.Groups {
		if g.ID == id {
			return g, true
		}
	}
	return Group{}, false
}

func (s *Store) validateGroup(g Group) error {
	if strings.TrimSpace(g.Name) == "" || len(g.Name) > 120 {
		return fmt.Errorf("group name is required (max 120)")
	}
	if strings.TrimSpace(g.Pattern) == "" && strings.TrimSpace(g.Regex) == "" && strings.TrimSpace(g.Geosite) == "" {
		return fmt.Errorf("group needs pattern, regex, or geosite")
	}
	if g.Pattern != "" {
		if _, err := normalizePattern(g.Pattern); err != nil {
			return fmt.Errorf("pattern: %w", err)
		}
	}
	if g.Regex != "" {
		if _, err := regexp.Compile(g.Regex); err != nil {
			return fmt.Errorf("invalid regex: %w", err)
		}
	}
	for _, p := range strings.Split(g.Geosite, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, err := normalizePattern(p); err != nil {
			return fmt.Errorf("geosite pattern %q: %w", p, err)
		}
	}
	if len(g.ExitIDs) == 0 {
		return fmt.Errorf("group needs at least one exit")
	}
	seen := map[string]bool{}
	for _, id := range g.ExitIDs {
		if _, ok := s.ExitByID(id); !ok {
			return fmt.Errorf("exit node %q not found", id)
		}
		if !s.exitEnabledLocked(id) {
			return fmt.Errorf("exit node %q is disabled", id)
		}
		if seen[id] {
			return fmt.Errorf("duplicate exit %q", id)
		}
		seen[id] = true
	}
	if g.L4Protocol != "" || g.L4Destination != "" || g.L4Port != 0 {
		if g.L4Protocol != "tcp" && g.L4Protocol != "udp" {
			return fmt.Errorf("l4_protocol must be tcp or udp")
		}
		if _, _, err := net.SplitHostPort(g.L4Destination); err != nil {
			return fmt.Errorf("l4_destination must be host:port")
		}
		if g.L4Port < 1 || g.L4Port > 65535 {
			return fmt.Errorf("l4_port must be 1-65535")
		}
	}
	if g.Priority < 0 || g.Priority > 1000 {
		return fmt.Errorf("priority must be 0-1000")
	}
	return nil
}

func (s *Store) AddGroup(name, pattern, regex, geosite string, exitIDs []string, l4Protocol, l4Destination string, l4Port, priority int, note string) (Group, error) {
	g := Group{
		ID: randomID(16), Name: strings.TrimSpace(name), Pattern: strings.TrimSpace(pattern),
		Regex: strings.TrimSpace(regex), Geosite: strings.TrimSpace(geosite), ExitIDs: append([]string(nil), exitIDs...),
		L4Protocol: strings.ToLower(l4Protocol), L4Destination: strings.TrimSpace(l4Destination), L4Port: l4Port,
		Enabled: true, Priority: priority, Created: time.Now().UTC().Format(time.RFC3339), Note: note,
	}
	if err := s.validateGroup(g); err != nil {
		return Group{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.data.Groups {
		if x.Name == g.Name {
			return Group{}, fmt.Errorf("group name already exists")
		}
	}
	s.data.Groups = append(s.data.Groups, g)
	if err := s.lockedSave(); err != nil {
		return Group{}, err
	}
	return g, nil
}

func (s *Store) UpdateGroup(id, name, pattern, regex, geosite string, exitIDs []string, l4Protocol, l4Destination string, l4Port, priority int, enabled bool, note string) (Group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i := range s.data.Groups {
		if s.data.Groups[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return Group{}, fmt.Errorf("group not found")
	}
	g := s.data.Groups[idx]
	g.Name = strings.TrimSpace(name)
	g.Pattern = strings.TrimSpace(pattern)
	g.Regex = strings.TrimSpace(regex)
	g.Geosite = strings.TrimSpace(geosite)
	g.ExitIDs = append([]string(nil), exitIDs...)
	g.L4Protocol = strings.ToLower(l4Protocol)
	g.L4Destination = strings.TrimSpace(l4Destination)
	g.L4Port = l4Port
	g.Enabled = enabled
	g.Priority = priority
	g.Note = note
	if err := s.validateGroup(g); err != nil {
		return Group{}, err
	}
	s.data.Groups[idx] = g
	if err := s.lockedSave(); err != nil {
		return Group{}, err
	}
	return g, nil
}

func (s *Store) DeleteGroup(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, g := range s.data.Groups {
		if g.ID == id {
			s.data.Groups = append(s.data.Groups[:i], s.data.Groups[i+1:]...)
			return s.lockedSave()
		}
	}
	return fmt.Errorf("group not found")
}

func (s *Store) AgentsView() []ExitAgent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ExitAgent, len(s.data.Agents))
	copy(out, s.data.Agents)
	return out
}

func (s *Store) AgentByID(id string) (ExitAgent, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, a := range s.data.Agents {
		if a.ID == id {
			return a, true
		}
	}
	return ExitAgent{}, false
}

func (s *Store) AgentByCertSHA(sha string) (ExitAgent, bool) {
	sha = normalizeCertSHA256(sha)
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, a := range s.data.Agents {
		if a.CertSHA256 != "" && a.CertSHA256 == sha && a.Enabled {
			return a, true
		}
	}
	return ExitAgent{}, false
}

func (s *Store) AddExitAgent(name, exitID string) (ExitAgent, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 120 {
		return ExitAgent{}, fmt.Errorf("agent name is required (max 120)")
	}
	if _, ok := s.ExitByID(exitID); !ok {
		return ExitAgent{}, fmt.Errorf("exit not found")
	}
	a := ExitAgent{ID: randomID(16), Name: name, ExitID: exitID, Enabled: true, Created: time.Now().UTC().Format(time.RFC3339)}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.data.Agents {
		if x.ExitID == exitID && x.Enabled {
			return ExitAgent{}, fmt.Errorf("exit already has an enabled agent")
		}
	}
	s.data.Agents = append(s.data.Agents, a)
	if err := s.lockedSave(); err != nil {
		return ExitAgent{}, err
	}
	return a, nil
}

func (s *Store) SetAgentCert(id, sha string) (ExitAgent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.data.Agents {
		if s.data.Agents[i].ID == id {
			s.data.Agents[i].CertSHA256 = normalizeCertSHA256(sha)
			if err := s.lockedSave(); err != nil {
				return ExitAgent{}, err
			}
			return s.data.Agents[i], nil
		}
	}
	return ExitAgent{}, fmt.Errorf("agent not found")
}

func (s *Store) TouchAgent(id, version string) (ExitAgent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	for i := range s.data.Agents {
		if s.data.Agents[i].ID == id {
			s.data.Agents[i].LastSeen = now
			if version != "" {
				s.data.Agents[i].Version = version
			}
			if err := s.lockedSave(); err != nil {
				return ExitAgent{}, err
			}
			return s.data.Agents[i], nil
		}
	}
	return ExitAgent{}, fmt.Errorf("agent not found")
}

func (s *Store) SetAgentEnabled(id string, enabled bool) (ExitAgent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.data.Agents {
		if s.data.Agents[i].ID == id {
			s.data.Agents[i].Enabled = enabled
			if err := s.lockedSave(); err != nil {
				return ExitAgent{}, err
			}
			return s.data.Agents[i], nil
		}
	}
	return ExitAgent{}, fmt.Errorf("agent not found")
}

func (s *Store) DeleteAgent(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, a := range s.data.Agents {
		if a.ID == id {
			s.data.Agents = append(s.data.Agents[:i], s.data.Agents[i+1:]...)
			return s.lockedSave()
		}
	}
	return fmt.Errorf("agent not found")
}

func (s *Store) SetGroupEnabled(id string, enabled bool) (Group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.data.Groups {
		if s.data.Groups[i].ID == id {
			s.data.Groups[i].Enabled = enabled
			if err := s.lockedSave(); err != nil {
				return Group{}, err
			}
			return s.data.Groups[i], nil
		}
	}
	return Group{}, fmt.Errorf("group not found")
}

func groupMatches(g Group, domain string) bool {
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	if g.Pattern != "" && patternMatches(g.Pattern, d) {
		return true
	}
	if g.Regex != "" {
		if ok, err := regexp.MatchString(g.Regex, d); err == nil && ok {
			return true
		}
	}
	for _, p := range strings.Split(g.Geosite, ",") {
		p = strings.TrimSpace(p)
		if p != "" && patternMatches(p, d) {
			return true
		}
	}
	return false
}

func (s *Store) evaluateGroup(domain string) (string, string, string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	best := -1
	var bestGroup Group
	for _, g := range s.data.Groups {
		if !g.Enabled || !groupMatches(g, domain) {
			continue
		}
		if best < 0 || g.Priority < bestGroup.Priority ||
			(g.Priority == bestGroup.Priority && g.Created < bestGroup.Created) {
			best = g.Priority
			bestGroup = g
		}
	}
	if best < 0 {
		return "", "", "", false
	}
	var exit ExitNode
	for _, id := range bestGroup.ExitIDs {
		if e, ok := s.ExitByID(id); ok && s.exitHealthyLocked(e) {
			exit = e
			break
		}
	}
	if exit.ID == "" {
		// A matching group with no healthy exit must fail closed rather than
		// allow direct resolution through the default policy.
		return "block", "group:" + bestGroup.ID, bestGroup.Name, true
	}
	action := "exit"
	if bestGroup.L4Protocol != "" {
		action = "l4"
	}
	return action, "group:" + bestGroup.ID, bestGroup.Name, true
}

// GroupSelectedExit returns the healthy exit chosen for a domain by the
// highest-priority matching group (or false if no group selects an exit).
func (s *Store) GroupSelectedExit(domain string) (ExitNode, bool) {
	action, ruleID, _, ok := s.evaluateGroup(domain)
	if !ok || (action != "exit" && action != "l4") {
		return ExitNode{}, false
	}
	id := strings.TrimPrefix(ruleID, "group:")
	if id == ruleID {
		return ExitNode{}, false
	}
	for _, g := range s.data.Groups {
		if g.ID == id && g.Enabled {
			for _, eid := range g.ExitIDs {
				if e, ok := s.ExitByID(eid); ok && s.exitHealthyLocked(e) {
					return e, true
				}
			}
		}
	}
	return ExitNode{}, false
}

func (s *Store) HasExitRule(domain string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, r := range s.data.Rules {
		if r.Enabled && r.Action == "exit" && patternMatches(r.Pattern, domain) {
			return true
		}
	}
	return false
}

func (s *Store) SetRuleEnabled(id string, enabled bool) (Rule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.data.Rules {
		if s.data.Rules[i].ID == id {
			s.data.Rules[i].Enabled = enabled
			if err := s.lockedSave(); err != nil {
				return Rule{}, err
			}
			return s.data.Rules[i], nil
		}
	}
	return Rule{}, fmt.Errorf("rule not found")
}

func (s *Store) DeleteRule(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, r := range s.data.Rules {
		if r.ID == id {
			s.data.Rules = append(s.data.Rules[:i], s.data.Rules[i+1:]...)
			return s.lockedSave()
		}
	}
	return fmt.Errorf("rule not found")
}

func ruleTier(r Rule, deviceID string) int {
	if r.Scope == "device" && r.DeviceID == deviceID {
		if r.Action == "block" {
			return 1
		}
		return 2
	}
	if r.Scope == "global" {
		if r.Action == "allow" || r.Action == "proxy" || r.Action == "exit" || r.Action == "l4" {
			return 3
		}
		return 4
	}
	return 0
}

func ruleRank(r Rule) int {
	if r.Action == "proxy" || r.Action == "exit" || r.Action == "l4" {
		return 0
	}
	return 1
}

// Evaluate returns allow/block/proxy and the rule that decided it. Precedence:
// device block > device allow/proxy > global allow/proxy > global block > default allow.
// Among allow/proxy rules at the same tier, proxy wins; then lower priority; then creation time.
func (s *Store) Evaluate(domain, deviceID string) (string, string, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	best := map[int]Rule{}
	for _, r := range s.data.Rules {
		if !r.Enabled {
			continue
		}
		tier := ruleTier(r, deviceID)
		if tier == 0 || !patternMatches(r.Pattern, domain) {
			continue
		}
		cur, ok := best[tier]
		if !ok || r.Priority < cur.Priority ||
			(r.Priority == cur.Priority && (ruleRank(r) < ruleRank(cur) ||
				(ruleRank(r) == ruleRank(cur) && r.Created < cur.Created))) {
			best[tier] = r
		}
	}
	for tier := 1; tier <= 4; tier++ {
		if r, ok := best[tier]; ok {
			return r.Action, r.ID, r.Pattern
		}
	}
	if action, ruleID, rulePattern, ok := s.evaluateGroup(domain); ok {
		return action, ruleID, rulePattern
	}
	if s.data.DefaultAction == "block" {
		return "block", "default", ""
	}
	return "allow", "default", ""
}

func (s *Store) NoteQuery(d Device, domain, qtype, action, upstream, ruleID, rulePattern string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.data.Devices {
		if s.data.Devices[i].ID == d.ID {
			s.data.Devices[i].Queries++
			if action == "block" {
				s.data.Devices[i].Blocked++
			}
			s.data.Devices[i].LastSeen = time.Now().UTC().Format(time.RFC3339)
			break
		}
	}
	s.data.Logs = append(s.data.Logs, LogEntry{
		TS:          time.Now().UTC().Format(time.RFC3339),
		DeviceID:    d.ID,
		Device:      d.Name,
		Domain:      domain,
		QType:       qtype,
		Action:      action,
		Upstream:    upstream,
		RuleID:      ruleID,
		RulePattern: rulePattern,
	})
	if len(s.data.Logs) > 1000 {
		s.data.Logs = append(s.data.Logs[:0], s.data.Logs[len(s.data.Logs)-1000:]...)
	}
	return s.lockedSave()
}

func (s *Store) RecentLogs(limit int, deviceID, action string) []LogEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > len(s.data.Logs) {
		limit = len(s.data.Logs)
	}
	out := make([]LogEntry, 0, limit)
	for i := len(s.data.Logs) - 1; i >= 0 && len(out) < limit; i-- {
		l := s.data.Logs[i]
		if deviceID != "" && l.DeviceID != deviceID {
			continue
		}
		if action != "" && l.Action != action {
			continue
		}
		out = append(out, l)
	}
	return out
}
