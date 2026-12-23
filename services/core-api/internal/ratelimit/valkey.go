package ratelimit

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/valkey-io/valkey-go"
)

// takeScript is one atomic token-bucket step. The clock is Valkey's own
// (TIME), so instances with skewed clocks share one view of every bucket.
// KEYS[1] bucket; ARGV burst, interval (microseconds), cost.
// Returns {allowed (0/1), whole tokens left, retry-after (microseconds)}.
const takeScript = `
local burst = tonumber(ARGV[1])
local every = tonumber(ARGV[2])
local cost = tonumber(ARGV[3])
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000000 + tonumber(t[2])
local s = redis.call('HMGET', KEYS[1], 't', 'ts')
local tokens, ts = tonumber(s[1]), tonumber(s[2])
if tokens == nil or ts == nil then
  tokens, ts = burst, now
end
if now > ts then
  tokens = math.min(burst, tokens + (now - ts) / every)
  ts = now
end
local allowed, retry = 0, 0
if tokens >= cost then
  tokens = tokens - cost
  allowed = 1
else
  retry = math.ceil((cost - tokens) * every)
end
redis.call('HSET', KEYS[1], 't', string.format('%.6f', tokens), 'ts', string.format('%d', ts))
redis.call('PEXPIRE', KEYS[1], math.ceil(burst * every / 1000) + 1000)
return {allowed, math.floor(tokens), retry}
`

// failScript adds one failure and starts the window on the first one.
// KEYS[1] counter; ARGV window (milliseconds). Returns the new count.
const failScript = `
local n = redis.call('INCR', KEYS[1])
redis.call('PEXPIRE', KEYS[1], ARGV[1], 'NX')
return n
`

// ValkeyOptions configure the shared backend.
type ValkeyOptions struct {
	Addr string // host:port
	TLS  bool
	// Password returns the AUTH password for each new connection (nil: no
	// AUTH), so a rotated password needs no restart.
	Password func(context.Context) (string, error)
}

// Valkey is the shared token-bucket backend. It connects lazily: if Valkey
// is down at startup or the client fails, it redials in the background at
// most once a second, and calls fail fast meanwhile.
type Valkey struct {
	opts   valkey.ClientOption
	script *valkey.Lua
	fail   *valkey.Lua
	logger *slog.Logger

	mu       sync.Mutex
	client   valkey.Client
	dialing  bool
	lastDial time.Time
	closed   bool
}

var errNotConnected = errors.New("ratelimit: not connected to valkey")

// NewValkey returns the backend and tries one connection now; a failure is
// logged, not returned, because fail-closed rules already refuse requests
// until Valkey is reachable.
func NewValkey(ctx context.Context, o ValkeyOptions, logger *slog.Logger) (*Valkey, error) {
	host, _, err := net.SplitHostPort(o.Addr)
	if err != nil || host == "" {
		return nil, errors.New("ratelimit: valkey address must be host:port")
	}
	co := valkey.ClientOption{
		InitAddress:       []string{o.Addr},
		ForceSingleClient: true,
		DisableCache:      true,
		ClientName:        "core-api",
		Dialer:            net.Dialer{Timeout: 2 * time.Second, KeepAlive: 15 * time.Second},
		ConnWriteTimeout:  2 * time.Second,
	}
	if o.TLS {
		co.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	}
	if o.Password != nil {
		password := o.Password
		co.AuthCredentialsFn = func(valkey.AuthCredentialsContext) (valkey.AuthCredentials, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			pw, err := password(ctx)
			if err != nil {
				return valkey.AuthCredentials{}, fmt.Errorf("ratelimit: valkey password: %w", err)
			}
			return valkey.AuthCredentials{Password: pw}, nil
		}
	}
	v := &Valkey{opts: co, script: valkey.NewLuaScript(takeScript), fail: valkey.NewLuaScript(failScript), logger: logger, dialing: true}
	v.dial(ctx)
	return v, nil
}

// dial connects and clears dialing. Callers set dialing first.
func (v *Valkey) dial(ctx context.Context) {
	c, err := valkey.NewClient(v.opts)
	v.mu.Lock()
	defer v.mu.Unlock()
	v.dialing, v.lastDial = false, time.Now()
	if err != nil {
		v.logger.WarnContext(ctx, "valkey unavailable", "error", err.Error())
		return
	}
	if v.closed {
		c.Close()
		return
	}
	v.client = c
}

// get returns the client, starting a background redial when there is none.
func (v *Valkey) get() (valkey.Client, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.client != nil {
		return v.client, nil
	}
	if !v.dialing && !v.closed && time.Since(v.lastDial) >= time.Second {
		v.dialing = true
		go v.dial(context.Background())
	}
	return nil, errNotConnected
}

func (v *Valkey) take(ctx context.Context, key string, r Rule, cost int) (Decision, error) {
	c, err := v.get()
	if err != nil {
		return Decision{}, err
	}
	args := []string{
		strconv.Itoa(r.Burst),
		strconv.FormatInt(r.Every.Microseconds(), 10),
		strconv.Itoa(cost),
	}
	res, err := v.script.Exec(ctx, c, []string{key}, args).ToArray()
	if err != nil {
		return Decision{}, err
	}
	if len(res) != 3 {
		return Decision{}, fmt.Errorf("ratelimit: unexpected script reply (%d values)", len(res))
	}
	var n [3]int64
	for i := range res {
		if n[i], err = res[i].AsInt64(); err != nil {
			return Decision{}, fmt.Errorf("ratelimit: unexpected script reply: %w", err)
		}
	}
	return Decision{Allowed: n[0] == 1, Remaining: int(n[1]), RetryAfter: time.Duration(n[2]) * time.Microsecond}, nil
}

func (v *Valkey) failures(ctx context.Context, key string, window time.Duration, add bool) (int, error) {
	c, err := v.get()
	if err != nil {
		return 0, err
	}
	if add {
		n, err := v.fail.Exec(ctx, c, []string{key}, []string{strconv.FormatInt(max(window.Milliseconds(), 1), 10)}).AsInt64()
		return int(n), err
	}
	n, err := c.Do(ctx, c.B().Get().Key(key).Build()).AsInt64()
	if valkey.IsValkeyNil(err) {
		return 0, nil
	}
	return int(n), err
}

func (v *Valkey) clear(ctx context.Context, key string) error {
	c, err := v.get()
	if err != nil {
		return err
	}
	return c.Do(ctx, c.B().Del().Key(key).Build()).Error()
}

// Close closes the client; later calls fail as unavailable.
func (v *Valkey) Close() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.closed = true
	if v.client != nil {
		v.client.Close()
		v.client = nil
	}
}
