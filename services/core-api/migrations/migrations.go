// Package migrations embeds the versioned SQL migration sets.
//
// Rules: forward-only (no Down sections), one logical change per file,
// explicit GRANTs to group roles instead of default privileges, and never
// edit a migration after it has been pushed.
package migrations

import (
	"embed"
	"io/fs"
)

//go:embed controlplane/*.sql tenant/*.sql
var embedded embed.FS

// ControlPlane returns the control-plane migration set.
func ControlPlane() fs.FS {
	sub, err := fs.Sub(embedded, "controlplane")
	if err != nil {
		panic(err) // the embedded path is fixed at compile time
	}
	return sub
}

// Tenant returns the tenant migration set, applied to every tenant database.
func Tenant() fs.FS {
	sub, err := fs.Sub(embedded, "tenant")
	if err != nil {
		panic(err)
	}
	return sub
}
