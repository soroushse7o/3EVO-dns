package main

import (
	"fmt"

	"github.com/go-ldap/ldap/v3"
)

type LDAPConfig struct {
	URL               string
	BindDN            string
	BindPassword      string
	UserBase          string
	UsernameAttribute string
	UserFilter        string
}

func (c *LDAPConfig) Authenticate(username, password string) (bool, error) {
	if c == nil || c.URL == "" {
		return false, nil
	}
	conn, err := ldap.DialURL(c.URL)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	if c.BindDN != "" {
		if err := conn.Bind(c.BindDN, c.BindPassword); err != nil {
			return false, err
		}
	}
	attr := c.UsernameAttribute
	if attr == "" {
		attr = "uid"
	}
	filter := fmt.Sprintf("(&(%s=%s)%s)", attr, ldap.EscapeFilter(username), c.UserFilter)
	searchReq := &ldap.SearchRequest{
		BaseDN:     c.UserBase,
		Scope:      ldap.ScopeWholeSubtree,
		Filter:     filter,
		Attributes: []string{},
	}
	result, err := conn.Search(searchReq)
	if err != nil {
		return false, err
	}
	if len(result.Entries) != 1 {
		return false, nil
	}
	if err := conn.Bind(result.Entries[0].DN, password); err != nil {
		return false, nil
	}
	return true, nil
}
