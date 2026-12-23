package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"go.yaml.in/yaml/v3"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/authz"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/config"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/database"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/health"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/httpserver"
	"github.com/Intruder-tech/Hosty/services/core-api/internal/identity"
)

// contractPath is the platform API contract, relative to this package.
const contractPath = "../../../../packages/contracts/openapi/platform.yaml"

type contract struct {
	OpenAPI  string                          `yaml:"openapi"`
	Security []map[string][]string           `yaml:"security"`
	Paths    map[string]map[string]operation `yaml:"paths"`
}

type operation struct {
	OperationID string                 `yaml:"operationId"`
	Security    *[]map[string][]string `yaml:"security"`
	Permission  string                 `yaml:"x-required-permission"`
	Responses   map[string]yaml.Node   `yaml:"responses"`
}

// public reports whether the operation is documented as needing no session.
func (o operation) public(c contract) bool {
	if o.Security != nil {
		return len(*o.Security) == 0
	}
	return len(c.Security) == 0
}

func (o operation) documents(status int) bool {
	_, ok := o.Responses[strconv.Itoa(status)]
	return ok
}

var specMethods = map[string]string{
	"get": http.MethodGet, "post": http.MethodPost, "put": http.MethodPut,
	"patch": http.MethodPatch, "delete": http.MethodDelete,
}

func loadContract(t *testing.T) contract {
	t.Helper()
	raw, err := os.ReadFile(contractPath)
	if err != nil {
		t.Fatalf("read contract: %v", err)
	}
	var c contract
	if err := yaml.Unmarshal(raw, &c); err != nil {
		t.Fatalf("parse contract: %v", err)
	}
	if !strings.HasPrefix(c.OpenAPI, "3.1.") {
		t.Fatalf("contract must be OpenAPI 3.1, got %q", c.OpenAPI)
	}
	for path, item := range c.Paths {
		for m := range item {
			if _, ok := specMethods[m]; !ok {
				t.Fatalf("%s: unsupported path item key %q", path, m)
			}
		}
	}
	return c
}

// platformHandler builds the real platform router on an unreachable
// database: every route and its middleware, but no stored sessions.
func platformHandler(t *testing.T) http.Handler {
	t.Helper()
	ctx := context.Background()
	cfg, err := config.Load(testEnv)
	if err != nil {
		t.Fatal(err)
	}
	logger := NewLogger(io.Discard, cfg)
	pool, err := database.NewPool(ctx, database.PoolConfig{URL: cfg.ControlPlaneDatabaseURL, MaxConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	plat, err := newPlatform(ctx, cfg, credentials{mfaKey: bytes.Repeat([]byte{7}, identity.MFAKeyLen)}, pool, logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(plat.close)
	hh := health.New(logger, cfg.ReadinessTimeout, database.Checker("control_plane_db", pool))
	return httpserver.NewRouter(cfg, httpserver.Deps{Logger: logger, Health: hh, Mount: plat.mount})
}

func routeKey(method, path string) string { return method + " " + path }

// TestRoutesMatchContract fails when a mounted route is missing from the
// contract or the contract documents a route that is not mounted.
func TestRoutesMatchContract(t *testing.T) {
	c := loadContract(t)
	h := platformHandler(t)
	routes, ok := h.(chi.Routes)
	if !ok {
		t.Fatalf("router %T does not expose its routes", h)
	}
	var mounted []string
	err := chi.Walk(routes, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if len(route) > 1 {
			route = strings.TrimSuffix(route, "/")
		}
		mounted = append(mounted, routeKey(method, route))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var documented []string
	for path, item := range c.Paths {
		for m := range item {
			documented = append(documented, routeKey(specMethods[m], path))
		}
	}
	for _, r := range mounted {
		if !slices.Contains(documented, r) {
			t.Errorf("mounted but not in the contract: %s", r)
		}
	}
	for _, r := range documented {
		if !slices.Contains(mounted, r) {
			t.Errorf("in the contract but not mounted: %s", r)
		}
	}
	if len(mounted) < 25 {
		t.Errorf("walked only %d routes; the walk is broken", len(mounted))
	}
}

// TestContractSecurityMatchesServer sends every documented operation without
// a session: operations documented as needing one must answer 401, public
// ones must not, and every answer must be a documented response.
func TestContractSecurityMatchesServer(t *testing.T) {
	c := loadContract(t)
	h := platformHandler(t)
	n := 0
	for path, item := range c.Paths {
		for m, op := range item {
			n++
			name := routeKey(specMethods[m], path)
			if op.OperationID == "" {
				t.Errorf("%s has no operationId", name)
			}
			target := strings.ReplaceAll(path, "{id}", "00000000-0000-4000-8000-000000000000")
			req := httptest.NewRequest(specMethods[m], target, strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			// One client address per operation: each checks one route, not
			// the shared rate limit.
			req.RemoteAddr = fmt.Sprintf("10.0.%d.%d:1234", n/250, n%250+1)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			got := rec.Code
			if !op.documents(got) {
				t.Errorf("%s answered %d, which the contract does not document", name, got)
			}
			switch public := op.public(c); {
			case public && got == http.StatusUnauthorized:
				t.Errorf("%s is documented as public but answered 401", name)
			case !public && got != http.StatusUnauthorized:
				t.Errorf("%s is documented as needing a session but answered %d without one", name, got)
			}
		}
	}
}

// TestContractPermissionsAreInTheCatalog checks that every documented
// permission is a catalog action of its route's realm (/platform or /org).
func TestContractPermissionsAreInTheCatalog(t *testing.T) {
	c := loadContract(t)
	az, err := authz.NewEvaluator(authz.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	var catalog []string
	for _, a := range az.Catalog() {
		catalog = append(catalog, string(a.Name))
	}
	n := 0
	for path, item := range c.Paths {
		for m, op := range item {
			if op.Permission == "" {
				continue
			}
			n++
			name := routeKey(specMethods[m], path)
			if !slices.Contains(catalog, op.Permission) {
				t.Errorf("%s: permission %q is not in the catalog", name, op.Permission)
			}
			realm := strings.SplitN(strings.TrimPrefix(path, "/"), "/", 2)[0]
			if !strings.HasPrefix(op.Permission, realm+".") {
				t.Errorf("%s: permission %q is not a %s action", name, op.Permission, realm)
			}
		}
	}
	if n == 0 {
		t.Fatal("no documented permissions; the contract was not read")
	}
}
