// Package audit provides an append-only, tamper-evident log of security-relevant
// actions on a JellyPhish deployment — authorization-gate decisions, kill-switch
// changes, and (over time) mutating operations.
//
// Records are written as JSON lines and hash-chained: each record's Hash is
// SHA256(prevHash + the record with its Hash field cleared). Because every
// record commits to the one before it, any later edit, reordering, or deletion
// of an entry breaks the chain and is detected by Verify. The log lives in its
// own file rather than the application database so that tampering with campaign
// data does not also let an attacker rewrite the audit trail unnoticed.
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// genesisHash is the PrevHash of the first record in a chain.
const genesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Event is a single append-only audit record.
type Event struct {
	Time     time.Time         `json:"time"`
	Actor    string            `json:"actor"`
	Action   string            `json:"action"`
	Target   string            `json:"target,omitempty"`
	Outcome  string            `json:"outcome,omitempty"`
	Details  map[string]string `json:"details,omitempty"`
	PrevHash string            `json:"prev_hash"`
	Hash     string            `json:"hash"`
}

// Logger is an append-only, hash-chained audit logger backed by a JSON-lines
// file. The zero value is disabled until Open is called with a non-empty path.
type Logger struct {
	mu       sync.Mutex
	path     string
	lastHash string
	enabled  bool
}

// Default is the process-wide audit logger.
var Default = &Logger{lastHash: genesisHash}

// Open configures the Default logger. See (*Logger).Open.
func Open(path string) error { return Default.Open(path) }

// Log appends an event to the Default logger.
func Log(e Event) error { return Default.Log(e) }

// Enabled reports whether the Default logger is active.
func Enabled() bool { return Default.Enabled() }

// Open points the logger at the given file and continues any existing chain by
// recovering its last hash. An empty path disables auditing (Log becomes a
// no-op), which keeps the logger usable in tests and single-user dev setups.
func (l *Logger) Open(path string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.path = path
	l.enabled = path != ""
	l.lastHash = genesisHash
	if !l.enabled {
		return nil
	}
	last, err := lastHashOf(path)
	if err != nil {
		return err
	}
	if last != "" {
		l.lastHash = last
	}
	return nil
}

// Enabled reports whether the logger is active.
func (l *Logger) Enabled() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.enabled
}

// Log appends an event, chaining it to the previous record. It is safe for
// concurrent use. When the logger is disabled it is a no-op.
func (l *Logger) Log(e Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.enabled {
		return nil
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	e.PrevHash = l.lastHash
	e.Hash = hashEvent(e)

	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	l.lastHash = e.Hash
	return nil
}

// hashEvent computes the chain hash of an event: SHA256 over the JSON encoding
// of the event with its Hash field cleared (PrevHash is included).
func hashEvent(e Event) string {
	e.Hash = ""
	b, _ := json.Marshal(e)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// lastHashOf returns the Hash of the final record in the file, or "" if the file
// does not exist or is empty.
func lastHashOf(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	defer f.Close()

	last := ""
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var e Event
		if err := json.Unmarshal(line, &e); err != nil {
			return "", fmt.Errorf("audit: corrupt record: %v", err)
		}
		last = e.Hash
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return last, nil
}

// Verify re-reads the chain at path and returns the number of valid records. It
// returns an error at the first record that has been altered, reordered, or
// removed, so a nil error means the whole trail is intact.
func Verify(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	prev := genesisHash
	count := 0
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var e Event
		if err := json.Unmarshal(line, &e); err != nil {
			return count, fmt.Errorf("audit: record %d is not valid JSON: %v", count+1, err)
		}
		if e.PrevHash != prev {
			return count, fmt.Errorf("audit: record %d breaks the chain (prev_hash mismatch)", count+1)
		}
		if hashEvent(e) != e.Hash {
			return count, fmt.Errorf("audit: record %d has been modified (hash mismatch)", count+1)
		}
		prev = e.Hash
		count++
	}
	if err := scanner.Err(); err != nil {
		return count, err
	}
	return count, nil
}
