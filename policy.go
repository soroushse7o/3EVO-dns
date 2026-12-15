package main

import (
	"fmt"
	"path"
	"strings"

	"golang.org/x/net/idna"
)

// patternMatches implements the rule language:
//
//	example.com          exact domain and all subdomains
//	*.example.com        subdomains only (not the apex)
//	*.example.*          glob wildcards (path.Match semantics)
//	example.*            glob wildcards
func patternMatches(pattern, domain string) bool {
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" {
		return false
	}
	if strings.ContainsAny(p, "*?") {
		if ok, err := path.Match(p, d); err == nil && ok {
			return true
		}
		return false
	}
	return d == p || strings.HasSuffix(d, "."+p)
}

// normalizePattern validates a rule pattern and normalizes it for storage.
// Trailing dots are removed (FQDN form), IDNs are converted to A-labels, and
// URLs/path-like values or malformed globs are rejected.
func normalizePattern(pattern string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(pattern))
	p = strings.TrimSuffix(p, ".")
	if p == "" {
		return "", fmt.Errorf("pattern is empty")
	}
	if strings.Contains(p, "://") || strings.ContainsAny(p, "/\\?#@:") {
		return "", fmt.Errorf("pattern must be a domain name, not a URL or path")
	}
	if strings.ContainsAny(p, "*?") {
		if _, err := path.Match(p, "example.com"); err != nil {
			return "", fmt.Errorf("invalid wildcard pattern: %w", err)
		}
		return p, nil
	}
	ascii, err := idna.Lookup.ToASCII(p)
	if err != nil {
		return "", fmt.Errorf("invalid domain: %w", err)
	}
	if strings.ContainsAny(ascii, "/\\?#@:") {
		return "", fmt.Errorf("invalid domain characters")
	}
	return ascii, nil
}
