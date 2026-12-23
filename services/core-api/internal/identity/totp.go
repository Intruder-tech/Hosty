package identity

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 TOTP uses HMAC-SHA-1, which authenticator apps require; HMAC-SHA-1 is not affected by SHA-1 collisions.
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// TOTP parameters (RFC 6238 defaults, the only ones every authenticator app
// honours): HMAC-SHA-1, 6 digits, 30-second steps. One step of clock skew is
// accepted either side.
const (
	totpDigits      = 6
	totpPeriod      = 30
	totpSkew        = 1
	totpSecretBytes = 20 // 160 bits, RFC 4226 recommendation
	totpIssuer      = "Hosty"
)

// Recovery codes: 10 bytes (80 bits) each, shown as 16 base32 characters.
const (
	recoveryCodeCount = 10
	recoveryCodeBytes = 10
	recoveryCodeLen   = 16
)

// MFAKeyLen is the required length of the MFA master key.
const MFAKeyLen = 32

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// hotp computes an RFC 4226 one-time password with the given digit count.
func hotp(key []byte, counter uint64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, bin%mod)
}

func totpStep(t time.Time) int64 { return t.Unix() / totpPeriod }

// normalizeTOTPCode strips spaces and returns the code if it is exactly
// totpDigits ASCII digits.
func normalizeTOTPCode(code string) (string, bool) {
	code = strings.ReplaceAll(code, " ", "")
	if len(code) != totpDigits {
		return "", false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return "", false
		}
	}
	return code, true
}

// matchTOTP returns the earliest time step in the skew window whose code
// equals code. Every step is computed and compared in constant time.
func matchTOTP(key []byte, code string, now time.Time) (int64, bool) {
	code, ok := normalizeTOTPCode(code)
	if !ok {
		return 0, false
	}
	cur := totpStep(now)
	var matched int64
	found := false
	for d := int64(-totpSkew); d <= totpSkew; d++ {
		step := cur + d
		if step < 0 {
			continue
		}
		eq := subtle.ConstantTimeCompare([]byte(hotp(key, uint64(step), totpDigits)), []byte(code)) == 1
		if eq && !found {
			matched, found = step, true
		}
	}
	return matched, found
}

// otpauthURI builds the provisioning URI that authenticator apps scan.
func otpauthURI(account string, secret []byte) string {
	label := url.PathEscape(totpIssuer + ":" + account)
	q := url.Values{}
	q.Set("secret", b32.EncodeToString(secret))
	q.Set("issuer", totpIssuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", fmt.Sprint(totpPeriod))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// newRecoveryCodes returns display codes (xxxx-xxxx-xxxx-xxxx, lower case).
func newRecoveryCodes() ([]string, error) {
	codes := make([]string, recoveryCodeCount)
	for i := range codes {
		b := make([]byte, recoveryCodeBytes)
		if _, err := rand.Read(b); err != nil {
			return nil, fmt.Errorf("identity: recovery code: %w", err)
		}
		s := strings.ToLower(b32.EncodeToString(b))
		codes[i] = s[0:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:16]
	}
	return codes, nil
}

// normalizeRecoveryCode accepts any case, hyphens and spaces.
func normalizeRecoveryCode(code string) (string, bool) {
	code = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(code))
	if len(code) != recoveryCodeLen {
		return "", false
	}
	if _, err := b32.DecodeString(code); err != nil {
		return "", false
	}
	return code, true
}

// mfaKeys holds subkeys derived from the MFA master key: one seals TOTP
// secrets at rest, the other keys recovery-code hashes so a database copy
// alone cannot be used to test guesses offline. The master key moves to the
// secret store in unit 1.7.
type mfaKeys struct {
	aead        cipher.AEAD
	recoveryMAC []byte
	aadPrefix   string // binds a sealed secret to its realm and subject
}

// mfaRealm names the subkeys and the authenticated-data prefix of one
// realm, so a factor of one realm never verifies in another.
type mfaRealm struct{ sealInfo, recoveryInfo, aadPrefix string }

var (
	platformMFARealm = mfaRealm{"hosty/identity/totp-secret/v1", "hosty/identity/recovery-code/v1", "platform_admin_totp:"}
	orgMFARealm      = mfaRealm{"hosty/identity/org-totp-secret/v1", "hosty/identity/org-recovery-code/v1", "org_user_totp:"}
)

const sealVersion byte = 1

var errSealed = errors.New("identity: sealed secret invalid")

func newMFAKeys(master []byte) (*mfaKeys, error) { return newRealmKeys(master, platformMFARealm) }

func newRealmKeys(master []byte, realm mfaRealm) (*mfaKeys, error) {
	if len(master) != MFAKeyLen {
		return nil, fmt.Errorf("identity: MFA key must be %d bytes", MFAKeyLen)
	}
	encKey, err := hkdf.Key(sha256.New, master, nil, realm.sealInfo, 32)
	if err != nil {
		return nil, err
	}
	macKey, err := hkdf.Key(sha256.New, master, nil, realm.recoveryInfo, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &mfaKeys{aead: aead, recoveryMAC: macKey, aadPrefix: realm.aadPrefix}, nil
}

func (k *mfaKeys) aad(subject string) []byte { return []byte(k.aadPrefix + subject) }

// seal encrypts a TOTP secret bound to its subject (the admin id, or the
// organization and user ids).
func (k *mfaKeys) seal(adminID string, secret []byte) ([]byte, error) {
	nonce := make([]byte, k.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("identity: nonce: %w", err)
	}
	out := append([]byte{sealVersion}, nonce...)
	return k.aead.Seal(out, nonce, secret, k.aad(adminID)), nil
}

// open decrypts a sealed TOTP secret; any tampering or a different admin id
// fails authentication.
func (k *mfaKeys) open(adminID string, blob []byte) ([]byte, error) {
	ns := k.aead.NonceSize()
	if len(blob) < 1+ns+k.aead.Overhead() || blob[0] != sealVersion {
		return nil, errSealed
	}
	pt, err := k.aead.Open(nil, blob[1:1+ns], blob[1+ns:], k.aad(adminID))
	if err != nil {
		return nil, errSealed
	}
	return pt, nil
}

// recoveryHash keys a normalized recovery code to its admin.
func (k *mfaKeys) recoveryHash(adminID, normalized string) []byte {
	m := hmac.New(sha256.New, k.recoveryMAC)
	m.Write([]byte(adminID))
	m.Write([]byte{0})
	m.Write([]byte(normalized))
	return m.Sum(nil)
}
