package secrets

import (
	"context"
	"maps"
	"sync"
)

// Memory is an in-process Store for tests. Fail, when set, is returned by
// every call (to simulate an outage or a revoked credential).
type Memory struct {
	mu       sync.Mutex
	versions map[string][]map[string]string
	Fail     error
}

// NewMemory returns an empty Memory store.
func NewMemory() *Memory { return &Memory{versions: map[string][]map[string]string{}} }

// SetFail sets the error every call returns (nil: none).
func (m *Memory) SetFail(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Fail = err
}

// Read implements Reader.
func (m *Memory) Read(ctx context.Context, path string) (Secret, error) {
	return m.ReadVersion(ctx, path, 0)
}

// ReadVersion implements Reader.
func (m *Memory) ReadVersion(_ context.Context, path string, version int) (Secret, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Fail != nil {
		return Secret{}, m.Fail
	}
	if !ValidPath(path) || version < 0 {
		return Secret{}, ErrInvalidPath
	}
	vs := m.versions[path]
	if version == 0 {
		version = len(vs)
	}
	if version < 1 || version > len(vs) {
		return Secret{}, ErrNotFound
	}
	return Secret{Data: maps.Clone(vs[version-1]), Version: version}, nil
}

// Write implements Writer.
func (m *Memory) Write(_ context.Context, path string, data map[string]string, cas int) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Fail != nil {
		return 0, m.Fail
	}
	if !ValidPath(path) {
		return 0, ErrInvalidPath
	}
	if cas >= 0 && cas != len(m.versions[path]) {
		return 0, ErrConflict
	}
	m.versions[path] = append(m.versions[path], maps.Clone(data))
	return len(m.versions[path]), nil
}
