package migrate

import (
	"testing"
	"testing/fstest"

	"github.com/Intruder-tech/Hosty/services/core-api/migrations"
)

func TestLatest(t *testing.T) {
	for name, tc := range map[string]struct {
		fs   fstest.MapFS
		want int64
		ok   bool
	}{
		"highest wins":   {fstest.MapFS{"00001_a.sql": {}, "00010_b.sql": {}, "00002_c.sql": {}}, 10, true},
		"ignores others": {fstest.MapFS{"00003_a.sql": {}, "README.md": {}, "00009_x.go": {}, "dir/00099_d.sql": {}}, 3, true},
		"empty":          {fstest.MapFS{"README.md": {}}, 0, false},
		"zero version":   {fstest.MapFS{"00000_a.sql": {}}, 0, false},
		"zero and valid": {fstest.MapFS{"00000_a.sql": {}, "00002_b.sql": {}}, 0, false},
		"overflow":       {fstest.MapFS{"99999999999999999999_a.sql": {}}, 0, false},
	} {
		got, err := Latest(tc.fs)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("%s: Latest = %d, %v; want %d (ok %v)", name, got, err, tc.want, tc.ok)
		}
	}
	if v, err := Latest(migrations.Tenant()); err != nil || v < 1 {
		t.Fatalf("tenant set: %d %v", v, err)
	}
	if v, err := Latest(migrations.ControlPlane()); err != nil || v < 6 {
		t.Fatalf("control-plane set: %d %v", v, err)
	}
}
