// Package cfaccess verifies the signed token Cloudflare Access adds to every request that
// passed its login (the Cf-Access-Jwt-Assertion header).
package cfaccess

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/axllent/mailpit/internal/logger"
)

const (
	// Header holds the token on requests from Cloudflare to the origin
	Header = "Cf-Access-Jwt-Assertion"

	// leeway allows for small clock differences
	leeway = 30 * time.Second

	// keysMaxAge is how long the signing keys are used before they are fetched again
	keysMaxAge = time.Hour

	// keysRetry is the minimum time between two fetches, so requests with made-up
	// key IDs cannot make us flood Cloudflare
	keysRetry = 30 * time.Second
)

// Verifier checks tokens of one Access application
type Verifier struct {
	issuer   string
	audience string
	client   *http.Client

	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	fetched time.Time // last successful fetch
	tried   time.Time // last attempt
}

// New returns a verifier for a team domain ("example.cloudflareaccess.com") and the
// audience (AUD) tag of the Access application.
func New(teamDomain, audience string) *Verifier {
	return &Verifier{
		issuer:   "https://" + teamDomain,
		audience: audience,
		client:   &http.Client{Timeout: 5 * time.Second},
	}
}

// VerifyRequest returns whether a request carries a valid token. Only the header is read:
// Cloudflare sets it on requests that passed Access, the cookie is for the browser.
func (v *Verifier) VerifyRequest(r *http.Request) bool {
	token := r.Header.Get(Header)
	if token == "" {
		return false
	}

	if err := v.verify(token, time.Now()); err != nil {
		logger.Log().Debugf("[access] token refused: %s", err.Error())
		return false
	}

	return true
}

// audiences accepts both forms the JWT standard allows: one string or a list
type audiences []string

func (a *audiences) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = audiences{one}
		return nil
	}

	return json.Unmarshal(b, (*[]string)(a))
}

func (a audiences) contains(s string) bool {
	for _, aud := range a {
		if aud == s {
			return true
		}
	}

	return false
}

func (v *Verifier) verify(token string, now time.Time) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("not a JWT")
	}

	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := decodeJSON(parts[0], &header); err != nil {
		return err
	}
	// the algorithm is fixed, never chosen by the token
	if header.Alg != "RS256" {
		return errors.New("unexpected algorithm")
	}

	var claims struct {
		Issuer    string    `json:"iss"`
		Audience  audiences `json:"aud"`
		Expires   int64     `json:"exp"`
		NotBefore int64     `json:"nbf"`
	}
	if err := decodeJSON(parts[1], &claims); err != nil {
		return err
	}
	if claims.Issuer != v.issuer {
		return errors.New("wrong issuer")
	}
	if v.audience == "" || !claims.Audience.contains(v.audience) {
		return errors.New("wrong audience")
	}
	if !now.Before(time.Unix(claims.Expires, 0).Add(leeway)) {
		return errors.New("expired")
	}
	if now.Add(leeway).Before(time.Unix(claims.NotBefore, 0)) {
		return errors.New("not valid yet")
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return errors.New("invalid signature encoding")
	}
	key := v.key(header.Kid, now)
	if key == nil {
		return errors.New("unknown signing key")
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))

	return rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig)
}

// key returns the signing key with an ID, fetching the keys when they are old or the ID
// is new (Cloudflare rotates them). When a fetch fails the keys we have stay in use.
func (v *Verifier) key(kid string, now time.Time) *rsa.PublicKey {
	v.mu.Lock()
	defer v.mu.Unlock()

	stale := now.Sub(v.fetched) > keysMaxAge
	if (v.keys[kid] == nil || stale) && now.Sub(v.tried) > keysRetry {
		v.tried = now
		if keys, err := v.fetchKeys(); err != nil {
			logger.Log().Warnf("[access] cannot fetch the signing keys: %s", err.Error())
		} else {
			v.keys = keys
			v.fetched = now
		}
	}

	return v.keys[kid]
}

func (v *Verifier) fetchKeys() (map[string]*rsa.PublicKey, error) {
	resp, err := v.client.Get(v.issuer + "/cdn-cgi/access/certs")
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP status %d", resp.StatusCode)
	}

	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, err
	}

	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		n, errN := base64.RawURLEncoding.DecodeString(k.N)
		e, errE := base64.RawURLEncoding.DecodeString(k.E)
		if k.Kty != "RSA" || k.Kid == "" || errN != nil || errE != nil || len(n) == 0 || len(e) == 0 || len(e) > 4 {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	if len(keys) == 0 {
		return nil, errors.New("no usable keys")
	}

	return keys, nil
}

func decodeJSON(part string, into any) error {
	b, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return errors.New("invalid encoding")
	}

	return json.Unmarshal(b, into)
}
