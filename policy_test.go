package main

import "testing"

func TestPatternMatchesWildcard(t *testing.T) {
	cases := []struct {
		pattern string
		domain  string
		want    bool
	}{
		{"*.example.*", "sub.example.com", true},
		{"*.example.*", "example.com", false},
		{"*.example.com", "sub.example.com", true},
		{"*.example.com", "example.com", false},
		{"example.*", "example.com", true},
		{"example.*", "example.com.evil", true}, // * spans dots by design
	}
	for _, c := range cases {
		if got := patternMatches(c.pattern, c.domain); got != c.want {
			t.Errorf("patternMatches(%q, %q) = %v, want %v", c.pattern, c.domain, got, c.want)
		}
	}
}

func TestIsBlocked(t *testing.T) {
	patterns := []string{
		"doubleclick.net",
		"*.example.com",
		"glob-*.test",
	}
	cases := []struct {
		domain string
		want   bool
	}{
		{"doubleclick.net", true},
		{"ads.doubleclick.net", true},
		{"notdoubleclick.net", false},
		{"example.com", false},
		{"sub.example.com", true},
		{"a.b.example.com", true},
		{"example.com.evil.test", false},
		{"glob-a.test", true},
		{"glob-a.b.test", true},
		{"DOUBLECLICK.NET", true},
		{"NotDoubleclick.net", false},
	}
	for _, c := range cases {
		got := false
		for _, p := range patterns {
			if patternMatches(p, c.domain) {
				got = true
				break
			}
		}
		if got != c.want {
			t.Errorf("pattern match for %q = %v, want %v (patterns %v)", c.domain, got, c.want, patterns)
		}
	}
}
