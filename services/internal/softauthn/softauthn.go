// Package softauthn is a minimal software WebAuthn authenticator (ES256, "none" attestation)
// used ONLY by automated tests and the lab probe to drive the real server-side passkey
// verification. It is not used by any product client.
package softauthn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"

	"os"
)

var b64 = base64.RawURLEncoding

// Authenticator holds one resident credential.
type Authenticator struct {
	Origin    string `json:"origin"`
	RPID      string `json:"rp_id"`
	CredID    []byte `json:"cred_id"`
	UserID    []byte `json:"user_id"`
	KeyDER    []byte `json:"key_der"`
	SignCount uint32 `json:"sign_count"`
	key       *ecdsa.PrivateKey
}

// Load reads an authenticator from a JSON file.
func Load(path string) (*Authenticator, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var a Authenticator
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, err
	}
	k, err := x509.ParseECPrivateKey(a.KeyDER)
	if err != nil {
		return nil, err
	}
	a.key = k
	return &a, nil
}

// Save writes the authenticator (0600).
func (a *Authenticator) Save(path string) error {
	b, _ := json.MarshalIndent(a, "", "  ")
	return os.WriteFile(path, b, 0o600)
}

// ---- minimal CBOR encoder (only what attestation objects need) ----

func cborHead(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	case n < 65536:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	default:
		b := []byte{major<<5 | 26, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(b[1:], uint32(n))
		return b
	}
}

func cborInt(v int64) []byte {
	if v >= 0 {
		return cborHead(0, uint64(v))
	}
	return cborHead(1, uint64(-1-v))
}
func cborBytes(b []byte) []byte { return append(cborHead(2, uint64(len(b))), b...) }
func cborText(s string) []byte  { return append(cborHead(3, uint64(len(s))), s...) }
func cborMap(n int) []byte      { return cborHead(5, uint64(n)) }

func coseKey(pub *ecdsa.PublicKey) []byte {
	x := pub.X.FillBytes(make([]byte, 32))
	y := pub.Y.FillBytes(make([]byte, 32))
	out := cborMap(5)
	out = append(out, cborInt(1)...)
	out = append(out, cborInt(2)...) // kty EC2
	out = append(out, cborInt(3)...)
	out = append(out, cborInt(-7)...) // alg ES256
	out = append(out, cborInt(-1)...)
	out = append(out, cborInt(1)...) // crv P-256
	out = append(out, cborInt(-2)...)
	out = append(out, cborBytes(x)...)
	out = append(out, cborInt(-3)...)
	out = append(out, cborBytes(y)...)
	return out
}

type creationOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	} `json:"publicKey"`
}

type requestOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		RPID      string `json:"rpId"`
	} `json:"publicKey"`
}

func clientData(typ, challenge, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}

// Create performs navigator.credentials.create() for the given options JSON and returns the
// credential JSON expected by the server, plus a new Authenticator.
func Create(optionsJSON []byte, origin string) (json.RawMessage, *Authenticator, error) {
	var o creationOptions
	if err := json.Unmarshal(optionsJSON, &o); err != nil {
		return nil, nil, err
	}
	if o.PublicKey.Challenge == "" {
		return nil, nil, errors.New("softauthn: no challenge")
	}
	userID, err := b64.DecodeString(o.PublicKey.User.ID)
	if err != nil {
		return nil, nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	credID := make([]byte, 32)
	_, _ = rand.Read(credID)
	der, _ := x509.MarshalECPrivateKey(k)
	a := &Authenticator{Origin: origin, RPID: o.PublicKey.RP.ID, CredID: credID, UserID: userID, KeyDER: der, key: k}
	rpHash := sha256.Sum256([]byte(a.RPID))
	auth := append([]byte{}, rpHash[:]...)
	auth = append(auth, 0x45)                // UP | UV | AT
	auth = append(auth, 0, 0, 0, 0)          // sign count
	auth = append(auth, make([]byte, 16)...) // AAGUID
	auth = append(auth, byte(len(credID)>>8), byte(len(credID)))
	auth = append(auth, credID...)
	auth = append(auth, coseKey(&k.PublicKey)...)
	att := cborMap(3)
	att = append(att, cborText("fmt")...)
	att = append(att, cborText("none")...)
	att = append(att, cborText("attStmt")...)
	att = append(att, cborMap(0)...)
	att = append(att, cborText("authData")...)
	att = append(att, cborBytes(auth)...)
	cd := clientData("webauthn.create", o.PublicKey.Challenge, origin)
	resp, _ := json.Marshal(map[string]any{
		"id": b64.EncodeToString(credID), "rawId": b64.EncodeToString(credID), "type": "public-key",
		"authenticatorAttachment": "platform",
		"response":                map[string]any{"clientDataJSON": b64.EncodeToString(cd), "attestationObject": b64.EncodeToString(att), "transports": []string{"internal"}},
		"clientExtensionResults":  map[string]any{},
	})
	return resp, a, nil
}

// Get performs navigator.credentials.get() and returns the assertion JSON.
func (a *Authenticator) Get(optionsJSON []byte) (json.RawMessage, error) {
	var o requestOptions
	if err := json.Unmarshal(optionsJSON, &o); err != nil {
		return nil, err
	}
	a.SignCount++
	rpHash := sha256.Sum256([]byte(a.RPID))
	auth := append([]byte{}, rpHash[:]...)
	auth = append(auth, 0x05) // UP | UV
	auth = binary.BigEndian.AppendUint32(auth, a.SignCount)
	cd := clientData("webauthn.get", o.PublicKey.Challenge, a.Origin)
	cdHash := sha256.Sum256(cd)
	msg := sha256.Sum256(append(append([]byte{}, auth...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, msg[:])
	if err != nil {
		return nil, err
	}
	resp, _ := json.Marshal(map[string]any{
		"id": b64.EncodeToString(a.CredID), "rawId": b64.EncodeToString(a.CredID), "type": "public-key",
		"authenticatorAttachment": "platform",
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(cd), "authenticatorData": b64.EncodeToString(auth),
			"signature": b64.EncodeToString(sig), "userHandle": b64.EncodeToString(a.UserID)},
		"clientExtensionResults": map[string]any{},
	})
	return resp, nil
}
