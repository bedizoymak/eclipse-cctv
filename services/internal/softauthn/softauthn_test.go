package softauthn

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

type user struct {
	id    []byte
	creds []webauthn.Credential
}

func (u *user) WebAuthnID() []byte                         { return u.id }
func (u *user) WebAuthnName() string                       { return "t@example.invalid" }
func (u *user) WebAuthnDisplayName() string                { return "t" }
func (u *user) WebAuthnCredentials() []webauthn.Credential { return u.creds }

const origin = "http://localhost:18080"

func newWA(t *testing.T, rpid, org string) *webauthn.WebAuthn {
	t.Helper()
	wa, err := webauthn.New(&webauthn.Config{RPDisplayName: "test", RPID: rpid, RPOrigins: []string{org}})
	if err != nil {
		t.Fatal(err)
	}
	return wa
}

func register(t *testing.T, wa *webauthn.WebAuthn, u *user, org string) (*Authenticator, error) {
	t.Helper()
	opts, sd, err := wa.BeginRegistration(u,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{ResidentKey: protocol.ResidentKeyRequirementRequired, UserVerification: protocol.VerificationRequired}))
	if err != nil {
		t.Fatal(err)
	}
	oj, _ := json.Marshal(opts)
	cred, a, err := Create(oj, org)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(cred))
	if err != nil {
		return nil, err
	}
	c, err := wa.CreateCredential(u, *sd, parsed)
	if err != nil {
		return nil, err
	}
	u.creds = append(u.creds, *c)
	return a, nil
}

func login(t *testing.T, wa *webauthn.WebAuthn, u *user, a *Authenticator, mut func([]byte) []byte) (*webauthn.Credential, error) {
	t.Helper()
	opts, sd, err := wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		t.Fatal(err)
	}
	oj, _ := json.Marshal(opts)
	asr, err := a.Get(oj)
	if err != nil {
		t.Fatal(err)
	}
	if mut != nil {
		asr = mut(asr)
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(asr))
	if err != nil {
		return nil, err
	}
	return wa.ValidateDiscoverableLogin(func(rawID, handle []byte) (webauthn.User, error) {
		if !bytes.Equal(handle, u.id) {
			t.Fatalf("unexpected user handle")
		}
		return u, nil
	}, *sd, parsed)
}

func TestRegisterAndLogin(t *testing.T) {
	wa := newWA(t, "localhost", origin)
	u := &user{id: []byte("0123456789abcdef0123456789abcdef")}
	a, err := register(t, wa, u, origin)
	if err != nil {
		t.Fatalf("go-webauthn rejected softauthn registration: %v", err)
	}
	if !u.creds[0].Flags.UserVerified {
		t.Fatal("UV flag not recorded")
	}
	c, err := login(t, wa, u, a, nil)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if c.Authenticator.SignCount != 1 || c.Authenticator.CloneWarning {
		t.Fatalf("sign count %d clone %v", c.Authenticator.SignCount, c.Authenticator.CloneWarning)
	}
	// persistence roundtrip
	p := filepath.Join(t.TempDir(), "pk.json")
	if err := a.Save(p); err != nil {
		t.Fatal(err)
	}
	b, err := Load(p)
	if err != nil || b.SignCount != 1 || !bytes.Equal(b.CredID, a.CredID) {
		t.Fatalf("load: %v", err)
	}
	u.creds[0].Authenticator.SignCount = c.Authenticator.SignCount
	if _, err := login(t, wa, u, b, nil); err != nil {
		t.Fatalf("login after reload: %v", err)
	}
}

func TestNegative(t *testing.T) {
	u := &user{id: []byte("0123456789abcdef0123456789abcdef")}
	t.Run("registration from wrong origin", func(t *testing.T) {
		wa := newWA(t, "localhost", origin)
		if _, err := register(t, wa, u, "http://evil.example"); err == nil {
			t.Fatal("accepted")
		}
	})
	wa := newWA(t, "localhost", origin)
	uu := &user{id: u.id}
	a, err := register(t, wa, uu, origin)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("assertion from wrong origin", func(t *testing.T) {
		b := *a
		b.Origin = "http://evil.example"
		if _, err := login(t, wa, uu, &b, nil); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("assertion for wrong RP ID", func(t *testing.T) {
		b := *a
		b.RPID = "evil.example"
		if _, err := login(t, wa, uu, &b, nil); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("tampered signature", func(t *testing.T) {
		_, err := login(t, wa, uu, a, func(j []byte) []byte {
			var m map[string]any
			_ = json.Unmarshal(j, &m)
			r := m["response"].(map[string]any)
			sig := []byte(r["signature"].(string))
			sig[10] ^= 1
			r["signature"] = string(sig)
			out, _ := json.Marshal(m)
			return out
		})
		if err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("other key, same credential id", func(t *testing.T) {
		other, err := register(t, newWA(t, "localhost", origin), &user{id: u.id}, origin)
		if err != nil {
			t.Fatal(err)
		}
		other.CredID = a.CredID
		if _, err := login(t, wa, uu, other, nil); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("cloned authenticator counter regression", func(t *testing.T) {
		c, err := login(t, wa, uu, a, nil)
		if err != nil {
			t.Fatal(err)
		}
		uu.creds[0].Authenticator.SignCount = c.Authenticator.SignCount
		clone := *a
		clone.SignCount = 0
		c2, err := login(t, wa, uu, &clone, nil)
		if err == nil && !c2.Authenticator.CloneWarning {
			t.Fatal("counter regression not flagged")
		}
	})
}
