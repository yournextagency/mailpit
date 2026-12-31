package cfaccess

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

const testAud = "test-audience"

type team struct {
	*httptest.Server
	key     *rsa.PrivateKey
	kid     string
	fetches int
	down    bool
}

func newTeam(t *testing.T) (*team, *Verifier) {
	t.Helper()

	tm := &team{key: newKey(t), kid: "one"}
	tm.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tm.fetches++
		if tm.down || r.URL.Path != "/cdn-cgi/access/certs" {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kid": tm.kid, "kty": "RSA", "alg": "RS256",
			"n": b64(tm.key.N.Bytes()), "e": b64(big.NewInt(int64(tm.key.E)).Bytes()),
		}}})
	}))
	t.Cleanup(tm.Close)

	v := New(tm.Listener.Addr().String(), testAud)
	v.client = tm.Client()

	return tm, v
}

func newKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func sign(t *testing.T, key *rsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	body := b64(h) + "." + b64(c)
	sum := sha256.Sum256([]byte(body))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return body + "." + b64(sig)
}

func TestVerify(t *testing.T) {
	tm, v := newTeam(t)
	now := time.Now()
	other := newKey(t)

	tests := []struct {
		name   string
		key    *rsa.PrivateKey
		header map[string]any
		claims map[string]any
		ok     bool
	}{
		{"valid", tm.key, nil, nil, true},
		{"audience as list", tm.key, nil, map[string]any{"aud": []string{"x", testAud}}, true},
		{"other application", tm.key, nil, map[string]any{"aud": "other"}, false},
		{"no audience", tm.key, nil, map[string]any{"aud": nil}, false},
		{"other team", tm.key, nil, map[string]any{"iss": "https://evil.cloudflareaccess.com"}, false},
		{"expired", tm.key, nil, map[string]any{"exp": now.Add(-time.Minute).Unix()}, false},
		{"no expiry", tm.key, nil, map[string]any{"exp": nil}, false},
		{"not valid yet", tm.key, nil, map[string]any{"nbf": now.Add(time.Minute).Unix()}, false},
		{"signed with another key", other, nil, nil, false},
		{"algorithm none", tm.key, map[string]any{"alg": "none"}, nil, false},
		{"algorithm HS256", tm.key, map[string]any{"alg": "HS256"}, nil, false},
		{"unknown key", tm.key, map[string]any{"kid": "nope"}, nil, false},
	}

	for _, tc := range tests {
		header := map[string]any{"alg": "RS256", "kid": tm.kid}
		claims := map[string]any{"iss": v.issuer, "aud": testAud, "exp": now.Add(time.Hour).Unix(), "nbf": now.Unix()}
		for k, val := range tc.header {
			header[k] = val
		}
		for k, val := range tc.claims {
			claims[k] = val
		}
		if err := v.verify(sign(t, tc.key, header, claims), now); (err == nil) != tc.ok {
			t.Errorf("%s: got error %v, expected ok=%v", tc.name, err, tc.ok)
		}
	}

	for _, token := range []string{"x", "a.b.c", "..", "a.b.c.d"} {
		if v.verify(token, now) == nil {
			t.Errorf("token %q must be refused", token)
		}
	}
}

func TestVerifyRequest(t *testing.T) {
	tm, v := newTeam(t)
	token := sign(t, tm.key, map[string]any{"alg": "RS256", "kid": tm.kid},
		map[string]any{"iss": v.issuer, "aud": testAud, "exp": time.Now().Add(time.Hour).Unix()})

	r := httptest.NewRequest("GET", "/", nil)
	if v.VerifyRequest(r) {
		t.Error("a request without a token must be refused")
	}

	r.AddCookie(&http.Cookie{Name: "CF_Authorization", Value: token})
	if v.VerifyRequest(r) {
		t.Error("the cookie alone must be refused")
	}

	r.Header.Set(Header, token)
	if !v.VerifyRequest(r) {
		t.Error("a valid token must be accepted")
	}
}

func TestKeyRotation(t *testing.T) {
	tm, v := newTeam(t)
	now := time.Now()
	token := func(kid string) string {
		return sign(t, tm.key, map[string]any{"alg": "RS256", "kid": kid},
			map[string]any{"iss": v.issuer, "aud": testAud, "exp": now.Add(24 * time.Hour).Unix()})
	}

	for range 3 {
		if err := v.verify(token("one"), now); err != nil {
			t.Fatal(err)
		}
	}
	// unknown key IDs right after a fetch do not cause another one
	_ = v.verify(token("made-up"), now)
	if tm.fetches != 1 {
		t.Fatalf("expected 1 fetch, got %d", tm.fetches)
	}

	// Cloudflare rotates: the new key is picked up
	tm.key, tm.kid = newKey(t), "two"
	now = now.Add(time.Minute)
	if err := v.verify(token("two"), now); err != nil {
		t.Fatalf("rotated key refused: %s", err)
	}

	// Cloudflare unreachable: known keys keep working
	tm.down = true
	now = now.Add(2 * time.Hour)
	if err := v.verify(token("two"), now); err != nil {
		t.Fatalf("known key refused while the key server is down: %s", err)
	}
}
