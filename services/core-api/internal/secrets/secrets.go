// Package secrets reads credentials from a secret store instead of
// configuration. The Store interface hides the backend; OpenBao (KV
// version 2, AppRole login) is the implementation. Secret values are never
// logged or included in errors.
package secrets

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sync"
)

// Secret is one version of a secret: string fields and the store's version
// number (1 for the first write).
type Secret struct {
	Data    map[string]string
	Version int
}

// Reader reads secrets. Paths are relative to the store's mount, such as
// "core-api/mfa".
type Reader interface {
	// Read returns the latest version.
	Read(ctx context.Context, path string) (Secret, error)
	// ReadVersion returns a specific version (1, 2, ...).
	ReadVersion(ctx context.Context, path string, version int) (Secret, error)
}

// Writer writes secrets.
type Writer interface {
	// Write stores a new version and returns its number. With cas >= 0 the
	// write succeeds only if the current version equals cas (0: the secret
	// must not exist); cas < 0 writes unconditionally.
	Write(ctx context.Context, path string, data map[string]string, cas int) (int, error)
}

// Store reads and writes secrets.
type Store interface {
	Reader
	Writer
}

var (
	// ErrNotFound: the secret (or version) does not exist.
	ErrNotFound = errors.New("secrets: not found")
	// ErrDenied: the store refused access.
	ErrDenied = errors.New("secrets: permission denied")
	// ErrConflict: a check-and-set write lost to another version.
	ErrConflict = errors.New("secrets: version conflict")
	// ErrInvalidPath: the path is not a plain lowercase path.
	ErrInvalidPath = errors.New("secrets: invalid path")
	// ErrMissingField: the secret lacks the requested field.
	ErrMissingField = errors.New("secrets: missing field")
)

// pathPattern admits lowercase segments only, so a path cannot climb out of
// the mount ("..") or reach another API ("sys/...") through the mount.
var pathPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*(/[a-z0-9][a-z0-9_-]*)*$`)

// ValidPath reports whether p is an acceptable secret path or mount.
func ValidPath(p string) bool { return len(p) <= 256 && pathPattern.MatchString(p) }

// Field reads one field of the latest version of a secret.
func Field(ctx context.Context, r Reader, path, field string) (string, error) {
	s, err := r.Read(ctx, path)
	if err != nil {
		return "", err
	}
	v, ok := s.Data[field]
	if !ok || v == "" {
		return "", fmt.Errorf("%w: %s#%s", ErrMissingField, path, field)
	}
	return v, nil
}

// FieldSource returns a function that reads a field on every call (so a
// rotated value is picked up at once) and falls back to the last value read
// when the store is unavailable. It does not fall back when the secret is
// gone or access was revoked: those are deliberate and fail closed.
func FieldSource(r Reader, path, field string, logger *slog.Logger) func(context.Context) (string, error) {
	var mu sync.Mutex
	var last string
	return func(ctx context.Context) (string, error) {
		v, err := Field(ctx, r, path, field)
		mu.Lock()
		defer mu.Unlock()
		switch {
		case err == nil:
			last = v
			return v, nil
		case last != "" && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrDenied) && !errors.Is(err, ErrMissingField):
			logger.WarnContext(ctx, "secret store unavailable; using the last value read", "path", path, "error", err.Error())
			return last, nil
		default:
			return "", err
		}
	}
}
