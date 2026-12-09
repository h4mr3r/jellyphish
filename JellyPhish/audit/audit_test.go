package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newLogger(t *testing.T) (*Logger, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	l := &Logger{lastHash: genesisHash}
	if err := l.Open(path); err != nil {
		t.Fatalf("Open: %v", err)
	}
	return l, path
}

func TestDisabledLoggerIsNoOp(t *testing.T) {
	l := &Logger{lastHash: genesisHash}
	if err := l.Open(""); err != nil {
		t.Fatalf("Open(\"\"): %v", err)
	}
	if l.Enabled() {
		t.Fatal("empty path should disable the logger")
	}
	if err := l.Log(Event{Action: "x"}); err != nil {
		t.Fatalf("Log on disabled logger should be a no-op, got: %v", err)
	}
}

func TestAppendAndVerify(t *testing.T) {
	l, path := newLogger(t)
	for _, a := range []string{"engagement.configured", "send.blocked", "killswitch.engage"} {
		if err := l.Log(Event{Actor: "test", Action: a}); err != nil {
			t.Fatalf("Log(%s): %v", a, err)
		}
	}
	n, err := Verify(path)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if n != 3 {
		t.Fatalf("expected 3 valid records, got %d", n)
	}
}

func TestChainSurvivesReopen(t *testing.T) {
	l, path := newLogger(t)
	if err := l.Log(Event{Action: "first"}); err != nil {
		t.Fatalf("Log: %v", err)
	}
	// A new logger opening the same file must continue the existing chain.
	l2 := &Logger{lastHash: genesisHash}
	if err := l2.Open(path); err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if err := l2.Log(Event{Action: "second"}); err != nil {
		t.Fatalf("Log after reopen: %v", err)
	}
	n, err := Verify(path)
	if err != nil {
		t.Fatalf("Verify after reopen: %v", err)
	}
	if n != 2 {
		t.Fatalf("expected 2 records after reopen, got %d", n)
	}
}

func TestTamperIsDetected(t *testing.T) {
	l, path := newLogger(t)
	_ = l.Log(Event{Actor: "a", Action: "send.blocked", Target: "victim@out.example"})
	_ = l.Log(Event{Actor: "a", Action: "send.allowed", Target: "victim@in.example"})

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	// Modify a field in the first record without recomputing its hash.
	tampered := strings.Replace(string(data), "victim@out.example", "victim@in.example", 1)
	if tampered == string(data) {
		t.Fatal("test setup failed to alter the record")
	}
	if err := os.WriteFile(path, []byte(tampered), 0600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := Verify(path); err == nil {
		t.Fatal("Verify must detect a modified record")
	}
}

func TestDeletionIsDetected(t *testing.T) {
	l, path := newLogger(t)
	_ = l.Log(Event{Action: "one"})
	_ = l.Log(Event{Action: "two"})
	_ = l.Log(Event{Action: "three"})

	data, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	// Drop the middle record; the chain must no longer verify.
	kept := lines[0] + "\n" + lines[2] + "\n"
	if err := os.WriteFile(path, []byte(kept), 0600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := Verify(path); err == nil {
		t.Fatal("Verify must detect a removed record")
	}
}
