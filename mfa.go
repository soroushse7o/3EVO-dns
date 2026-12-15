package main

import (
	"fmt"
	"time"

	"github.com/pquerna/otp/totp"
)

func (s *Store) MFAForUser(userID string) (MFA, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.data.MFA[userID]
	return m, ok
}

func (s *Store) SetMFA(userID, secret string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.userLocked(userID); !ok {
		return fmt.Errorf("user not found")
	}
	s.data.MFA[userID] = MFA{UserID: userID, Secret: secret}
	return s.lockedSave()
}

func (s *Store) ClearMFA(userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.userLocked(userID); !ok {
		return fmt.Errorf("user not found")
	}
	delete(s.data.MFA, userID)
	return s.lockedSave()
}

// VerifyMFA checks a TOTP code and rejects reuse of the same 30-second step.
func (s *Store) VerifyMFA(userID, code string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.data.MFA[userID]
	if !ok {
		return false, nil
	}
	step := time.Now().Unix() / 30
	if m.LastStep >= step {
		return false, nil
	}
	if !totp.Validate(code, m.Secret) {
		return false, nil
	}
	m.LastStep = step
	s.data.MFA[userID] = m
	if err := s.lockedSave(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) userLocked(userID string) (User, bool) {
	for _, u := range s.data.Users {
		if u.ID == userID {
			return u, true
		}
	}
	return User{}, false
}
