// Package proto contains the Eclipse CCTV wire protocol shared by gateway, cloud and clients:
// self-certifying identities, signed envelopes and pairing proofs.
//
// Cryptography: ECDSA P-256 with SHA-256, signatures encoded as IEEE P1363 (r||s, 64 bytes)
// so they are byte-compatible with WebCrypto. HMAC-SHA256 for pairing proofs. No custom primitives.
package proto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// IDPrefix values for self-certifying identifiers.
const (
	PrefixGateway = "gw_"
	PrefixDevice  = "dev_"
	idHashChars   = 32 // 32 base32 chars = 160 bits of SHA-256(SPKI)
)

// Identity is an ECDSA P-256 key pair with its self-certifying ID.
type Identity struct {
	Key  *ecdsa.PrivateKey
	SPKI []byte // DER SubjectPublicKeyInfo
	ID   string
}

// IDFromSPKI derives the self-certifying ID for a DER SPKI.
func IDFromSPKI(prefix string, spki []byte) string {
	h := sha256.Sum256(spki)
	return prefix + strings.ToLower(b32.EncodeToString(h[:]))[:idHashChars]
}

// ParseSPKI parses a DER SPKI and requires an ECDSA P-256 key.
func ParseSPKI(spki []byte) (*ecdsa.PublicKey, error) {
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, fmt.Errorf("parse spki: %w", err)
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("spki: not an ECDSA P-256 key")
	}
	return ec, nil
}

// VerifyIDMatchesSPKI checks that id is the self-certifying ID of spki.
func VerifyIDMatchesSPKI(prefix, id string, spki []byte) error {
	if IDFromSPKI(prefix, spki) != id {
		return errors.New("identity: id does not match public key")
	}
	return nil
}

// NewIdentity generates a fresh P-256 identity.
func NewIdentity(prefix string) (*Identity, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return identityFromKey(prefix, k)
}

func identityFromKey(prefix string, k *ecdsa.PrivateKey) (*Identity, error) {
	spki, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return nil, err
	}
	return &Identity{Key: k, SPKI: spki, ID: IDFromSPKI(prefix, spki)}, nil
}

// LoadOrCreateIdentity loads a PKCS#8 PEM key from path or creates one with mode 0600.
func LoadOrCreateIdentity(prefix, path string) (*Identity, bool, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		blk, _ := pem.Decode(data)
		if blk == nil || blk.Type != "PRIVATE KEY" {
			return nil, false, errors.New("identity: invalid PEM")
		}
		anyKey, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, false, err
		}
		k, ok := anyKey.(*ecdsa.PrivateKey)
		if !ok || k.Curve != elliptic.P256() {
			return nil, false, errors.New("identity: not a P-256 key")
		}
		id, err := identityFromKey(prefix, k)
		return id, false, err
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	id, err := NewIdentity(prefix)
	if err != nil {
		return nil, false, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(id.Key)
	if err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, false, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return nil, false, err
	}
	return id, true, nil
}

// Sign signs msg (SHA-256) and returns a 64-byte P1363 signature.
func (id *Identity) Sign(msg []byte) ([]byte, error) {
	return SignP1363(id.Key, msg)
}

// SignP1363 signs msg with SHA-256 and returns r||s (32 bytes each).
func SignP1363(k *ecdsa.PrivateKey, msg []byte) ([]byte, error) {
	h := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, k, h[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out, nil
}

// VerifyP1363 verifies a 64-byte r||s signature over SHA-256(msg).
func VerifyP1363(pub *ecdsa.PublicKey, msg, sig []byte) bool {
	if len(sig) != 64 || pub == nil {
		return false
	}
	h := sha256.Sum256(msg)
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	return ecdsa.Verify(pub, h[:], r, s)
}
