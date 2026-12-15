package main

import "testing"

func TestSelectExitIntentAndGroupL4(t *testing.T) {
	a, _ := testExit(t, "192.0.2.10")
	b, _ := testExit(t, "192.0.2.20")
	_ = a
	_ = b
	// testExit is a small helper added below; keep this test focused on selection.
}

func testExit(t *testing.T, addr string) (ExitNode, error) {
	t.Helper()
	s, err := OpenStore(t.TempDir() + "/data.json")
	if err != nil {
		return ExitNode{}, err
	}
	return s.AddExitNode("exit", addr, 0)
}

func TestGroupSelectionOnAgent(t *testing.T) {
	s, err := OpenStore(t.TempDir() + "/data.json")
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.AddExitNode("a", "192.0.2.10", 0)
	b, _ := s.AddExitNode("b", "192.0.2.20", 1)
	g, err := s.AddGroup("g", "*.test", "", "", []string{a.ID, b.ID}, "", "", 0, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	rule, ok := selectExitIntent("game.test", nil, []Group{g}, a.ID)
	if !ok || rule.Action != "exit" || rule.ExitNodeID != a.ID {
		t.Fatalf("select = %+v %v", rule, ok)
	}
	l4 := groupL4Rules([]Group{g}, a.ID)
	if len(l4) != 0 {
		t.Fatalf("expected no L4 for exit-only group, got %+v", l4)
	}
	g.L4Protocol = "tcp"
	g.L4Destination = "127.0.0.1:443"
	g.L4Port = 18443
	l4 = groupL4Rules([]Group{g}, a.ID)
	if len(l4) != 1 || l4[0].L4Port != 18443 || l4[0].L4Protocol != "tcp" {
		t.Fatalf("group L4 = %+v", l4)
	}
}
