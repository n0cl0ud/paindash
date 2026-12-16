package auth

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"
)

// keyring holds the keys of the session cookies. The first one seals, all of
// them open: adding a key on top of a key file replaces it without signing
// anyone out, and removing a key ends the sessions that it sealed.
type keyring struct {
	path string // of the key file, "" for a fixed key
	log  *slog.Logger
	now  func() time.Time

	mu      sync.Mutex
	aeads   []cipher.AEAD
	modTime time.Time
	checked time.Time
}

func newKeyring(c SessionConfig) (*keyring, error) {
	k := &keyring{path: c.KeyFile, log: c.Log, now: time.Now}
	if k.path != "" {
		if err := k.load(); err != nil {
			return nil, fmt.Errorf("PAINDASH_SESSION_KEY_FILE: %w", err)
		}
		return k, nil
	}
	var err error
	k.aeads, err = newAEADs([][]byte{c.Key})
	return k, err
}

func newAEADs(keys [][]byte) ([]cipher.AEAD, error) {
	var out []cipher.AEAD
	for _, key := range keys {
		if len(key) != 32 {
			return nil, errors.New("session key: want 32 bytes")
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		out = append(out, aead)
	}
	return out, nil
}

// load reads the key file.
func (k *keyring) load() error {
	st, err := os.Stat(k.path)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(k.path)
	if err != nil {
		return err
	}
	keys, err := parseKeys(b)
	if err != nil {
		return err
	}
	aeads, err := newAEADs(keys)
	if err != nil {
		return err
	}
	k.aeads, k.modTime = aeads, st.ModTime()
	return nil
}

// parseKeys reads one key per line: 32 random bytes in base64 or hexadecimal.
// Empty lines and the ones that start with # are skipped.
func parseKeys(b []byte) ([][]byte, error) {
	var keys [][]byte
	sc := bufio.NewScanner(bytes.NewReader(b))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, err := hex.DecodeString(line)
		if err != nil {
			line = strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(line, "="))
			key, err = base64.RawStdEncoding.DecodeString(line)
		}
		if err != nil || len(key) != 32 {
			return nil, fmt.Errorf("line %d: want 32 random bytes in base64 (openssl rand -base64 32)", n)
		}
		keys = append(keys, key)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("no key")
	}
	return keys, nil
}

// current returns the keys, after reading the file again if it changed (at
// most every 10 s).
func (k *keyring) current() []cipher.AEAD {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.path != "" && k.now().Sub(k.checked) >= 10*time.Second {
		k.checked = k.now()
		if st, err := os.Stat(k.path); err == nil && !st.ModTime().Equal(k.modTime) {
			if err := k.load(); err != nil {
				k.log.Warn("session keys not reloaded, previous ones kept", "file", k.path, "err", err)
			} else {
				k.log.Info("session keys reloaded", "keys", len(k.aeads))
			}
		}
	}
	return k.aeads
}
