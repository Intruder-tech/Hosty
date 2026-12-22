// Package identity implements authentication for platform administrators:
// password hashing, login throttling, server-side sessions and the HTTP
// endpoints of the platform realm. Organization identities are added in
// Phase 2 on the same primitives.
package identity

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Argon2Params are the Argon2id cost parameters (RFC 9106).
type Argon2Params struct {
	MemoryKiB uint32
	Time      uint32
	Threads   uint8
	SaltLen   uint32
	KeyLen    uint32
}

// DefaultArgon2Params exceed the OWASP minimum (19 MiB, t=2, p=1).
var DefaultArgon2Params = Argon2Params{MemoryKiB: 64 * 1024, Time: 3, Threads: 2, SaltLen: 16, KeyLen: 32}

// Password length limits. Admins authenticate with a single factor until
// unit 1.4, so the NIST SP 800-63B single-factor minimum of 15 applies.
const (
	MinPasswordLen = 15
	MaxPasswordLen = 256
)

var (
	ErrPasswordPolicy = fmt.Errorf("password must be %d to %d characters", MinPasswordLen, MaxPasswordLen)
	errMalformedHash  = errors.New("identity: malformed password hash")
)

// Hasher hashes and verifies passwords. A semaphore bounds concurrent hashes
// so login floods cannot exhaust memory (each hash allocates MemoryKiB).
type Hasher struct {
	params Argon2Params
	sem    chan struct{}
}

// NewHasher returns a Hasher allowing at most concurrency simultaneous hashes.
func NewHasher(p Argon2Params, concurrency int) *Hasher {
	return &Hasher{params: p, sem: make(chan struct{}, concurrency)}
}

// CheckPolicy validates a new password. Length is counted in characters.
func CheckPolicy(password string) error {
	n := len([]rune(password))
	if n < MinPasswordLen || len(password) > MaxPasswordLen {
		return ErrPasswordPolicy
	}
	return nil
}

func (h *Hasher) acquire(ctx context.Context) error {
	select {
	case h.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *Hasher) release() { <-h.sem }

// Hash returns a PHC-format Argon2id hash.
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	if len(password) > MaxPasswordLen {
		return "", ErrPasswordPolicy
	}
	salt := make([]byte, h.params.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("identity: salt: %w", err)
	}
	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	defer h.release()
	p := h.params
	key := argon2.IDKey([]byte(password), salt, p.Time, p.MemoryKiB, p.Threads, p.KeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, p.MemoryKiB, p.Time, p.Threads,
		b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

var b64 = base64.RawStdEncoding

type decoded struct {
	p    Argon2Params
	salt []byte
	key  []byte
}

func decode(encoded string) (decoded, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return decoded{}, errMalformedHash
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return decoded{}, errMalformedHash
	}
	var d decoded
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &d.p.MemoryKiB, &d.p.Time, &d.p.Threads); err != nil {
		return decoded{}, errMalformedHash
	}
	// Refuse absurd stored parameters (corrupted or hostile rows) that would
	// let one verification consume unbounded memory or CPU.
	if d.p.MemoryKiB < 8*1024 || d.p.MemoryKiB > 1024*1024 || d.p.Time < 1 || d.p.Time > 10 || d.p.Threads < 1 || d.p.Threads > 16 {
		return decoded{}, errMalformedHash
	}
	var err error
	if d.salt, err = b64.DecodeString(parts[4]); err != nil || len(d.salt) < 16 {
		return decoded{}, errMalformedHash
	}
	if d.key, err = b64.DecodeString(parts[5]); err != nil || len(d.key) < 16 {
		return decoded{}, errMalformedHash
	}
	d.p.SaltLen, d.p.KeyLen = uint32(len(d.salt)), uint32(len(d.key))
	return d, nil
}

// Verify reports whether password matches encoded, in constant time with
// respect to the key comparison.
func (h *Hasher) Verify(ctx context.Context, encoded, password string) (bool, error) {
	if len(password) > MaxPasswordLen {
		return false, nil
	}
	d, err := decode(encoded)
	if err != nil {
		return false, err
	}
	if err := h.acquire(ctx); err != nil {
		return false, err
	}
	defer h.release()
	key := argon2.IDKey([]byte(password), d.salt, d.p.Time, d.p.MemoryKiB, d.p.Threads, d.p.KeyLen)
	return subtle.ConstantTimeCompare(key, d.key) == 1, nil
}

// NeedsRehash reports whether encoded was produced with different parameters.
func (h *Hasher) NeedsRehash(encoded string) bool {
	d, err := decode(encoded)
	return err != nil || d.p != h.params
}
