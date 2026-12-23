package secrets

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxResponse    = 1 << 20
	requestTimeout = 10 * time.Second
)

// OpenBaoConfig configures the OpenBao client.
type OpenBaoConfig struct {
	// Addr is the server's base URL, such as https://bao.internal:8200.
	Addr string
	// Mount is the KV version 2 mount, such as "secret".
	Mount string
	// RoleID and SecretID are the AppRole credentials. Secret: never log.
	RoleID, SecretID string
	// CAPEM optionally pins the CA certificates that sign the server's
	// certificate (PEM). Empty: the system roots.
	CAPEM []byte
}

// OpenBao reads and writes KV version 2 secrets, logging in with AppRole.
// The token is renewed by logging in again before its lease ends, and once
// more if the server rejects it (revoked early).
type OpenBao struct {
	base   *url.URL
	mount  string
	roleID string
	secret string
	client *http.Client
	now    func() time.Time

	mu      sync.Mutex
	token   string
	expires time.Time
}

// NewOpenBao validates cfg and returns a client. It does not contact the
// server.
func NewOpenBao(cfg OpenBaoConfig) (*OpenBao, error) {
	u, err := url.Parse(cfg.Addr)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return nil, errors.New("secrets: openbao address must be a bare http(s) URL")
	}
	if !ValidPath(cfg.Mount) || strings.Contains(cfg.Mount, "/") {
		return nil, errors.New("secrets: invalid openbao mount")
	}
	if cfg.RoleID == "" || cfg.SecretID == "" {
		return nil, errors.New("secrets: openbao role id and secret id are required")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if len(cfg.CAPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(cfg.CAPEM) {
			return nil, errors.New("secrets: openbao CA file holds no certificate")
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	u.Path = ""
	return &OpenBao{
		base: u, mount: cfg.Mount, roleID: cfg.RoleID, secret: cfg.SecretID, now: time.Now,
		client: &http.Client{
			Transport: tr,
			Timeout:   requestTimeout,
			// The token travels in a custom header, which net/http would
			// forward to any redirect target: never follow redirects.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

type apiError struct {
	status int
	msg    string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("secrets: openbao status %d: %s", e.status, e.msg)
}

// call sends one request. out may be nil.
func (b *OpenBao) call(ctx context.Context, method, path, token string, in, out any) error {
	var body io.Reader
	if in != nil {
		buf, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, b.base.String()+"/v1/"+path, body)
	if err != nil {
		return err
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return fmt.Errorf("secrets: openbao request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return fmt.Errorf("secrets: openbao response: %w", err)
	}
	if len(raw) > maxResponse {
		return errors.New("secrets: openbao response too large")
	}
	if resp.StatusCode >= 300 {
		// Error bodies hold messages, never secret data; keep them short.
		var e struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(raw, &e)
		msg := strings.Join(e.Errors, "; ")
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return &apiError{status: resp.StatusCode, msg: msg}
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return errors.New("secrets: openbao response is not valid JSON")
		}
	}
	return nil
}

// login obtains a token with AppRole. Called with b.mu held.
func (b *OpenBao) login(ctx context.Context) error {
	var resp struct {
		Auth *struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int64  `json:"lease_duration"`
		} `json:"auth"`
	}
	err := b.call(ctx, http.MethodPost, "auth/approle/login", "", map[string]string{"role_id": b.roleID, "secret_id": b.secret}, &resp)
	if err != nil {
		if ae, ok := errors.AsType[*apiError](err); ok && ae.status < 500 {
			return fmt.Errorf("%w: approle login rejected", ErrDenied)
		}
		return err
	}
	if resp.Auth == nil || resp.Auth.ClientToken == "" {
		return errors.New("secrets: openbao login returned no token")
	}
	b.token = resp.Auth.ClientToken
	// Log in again after three quarters of the lease; a lease of 0 does not
	// expire.
	if resp.Auth.LeaseDuration > 0 {
		b.expires = b.now().Add(time.Duration(resp.Auth.LeaseDuration) * time.Second * 3 / 4)
	} else {
		b.expires = time.Time{}
	}
	return nil
}

func (b *OpenBao) currentToken(ctx context.Context, force bool) (string, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	fresh := false
	if force || b.token == "" || (!b.expires.IsZero() && !b.now().Before(b.expires)) {
		if err := b.login(ctx); err != nil {
			return "", false, err
		}
		fresh = true
	}
	return b.token, fresh, nil
}

// authed sends an authenticated request, logging in again once if a cached
// token is refused.
func (b *OpenBao) authed(ctx context.Context, method, path string, in, out any) error {
	tok, fresh, err := b.currentToken(ctx, false)
	if err != nil {
		return err
	}
	err = b.call(ctx, method, path, tok, in, out)
	if ae, ok := errors.AsType[*apiError](err); ok && ae.status == http.StatusForbidden && !fresh {
		if tok, _, err = b.currentToken(ctx, true); err != nil {
			return err
		}
		err = b.call(ctx, method, path, tok, in, out)
	}
	return mapError(err)
}

func mapError(err error) error {
	ae, ok := errors.AsType[*apiError](err)
	if !ok {
		return err
	}
	switch {
	case ae.status == http.StatusNotFound:
		return ErrNotFound
	case ae.status == http.StatusForbidden:
		return ErrDenied
	case ae.status == http.StatusBadRequest && strings.Contains(ae.msg, "check-and-set"):
		return ErrConflict
	}
	return err
}

// Read implements Reader.
func (b *OpenBao) Read(ctx context.Context, path string) (Secret, error) {
	return b.ReadVersion(ctx, path, 0)
}

// ReadVersion implements Reader; version 0 means the latest.
func (b *OpenBao) ReadVersion(ctx context.Context, path string, version int) (Secret, error) {
	if !ValidPath(path) || version < 0 {
		return Secret{}, ErrInvalidPath
	}
	p := b.mount + "/data/" + path
	if version > 0 {
		p += "?version=" + strconv.Itoa(version)
	}
	var resp struct {
		Data *struct {
			Data     map[string]any `json:"data"`
			Metadata struct {
				Version      int    `json:"version"`
				DeletionTime string `json:"deletion_time"`
				Destroyed    bool   `json:"destroyed"`
			} `json:"metadata"`
		} `json:"data"`
	}
	if err := b.authed(ctx, http.MethodGet, p, nil, &resp); err != nil {
		return Secret{}, err
	}
	if resp.Data == nil || resp.Data.Data == nil || resp.Data.Metadata.Destroyed || resp.Data.Metadata.DeletionTime != "" {
		return Secret{}, ErrNotFound
	}
	data := make(map[string]string, len(resp.Data.Data))
	for k, v := range resp.Data.Data {
		s, ok := v.(string)
		if !ok {
			return Secret{}, fmt.Errorf("secrets: %s field %q is not a string", path, k)
		}
		data[k] = s
	}
	return Secret{Data: data, Version: resp.Data.Metadata.Version}, nil
}

// Write implements Writer.
func (b *OpenBao) Write(ctx context.Context, path string, data map[string]string, cas int) (int, error) {
	if !ValidPath(path) {
		return 0, ErrInvalidPath
	}
	in := map[string]any{"data": data}
	if cas >= 0 {
		in["options"] = map[string]int{"cas": cas}
	}
	var resp struct {
		Data *struct {
			Version int `json:"version"`
		} `json:"data"`
	}
	if err := b.authed(ctx, http.MethodPost, b.mount+"/data/"+path, in, &resp); err != nil {
		return 0, err
	}
	if resp.Data == nil || resp.Data.Version < 1 {
		return 0, errors.New("secrets: openbao write returned no version")
	}
	return resp.Data.Version, nil
}
