package proto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"strings"
)

// Pairing codes have the form EC1.<gateway_id>.<secret>, where secret is 128 random bits in
// lower-case base32 (26 chars). The code is shown only on the gateway host / LAN.
const pairPrefix = "EC1."

// PairingCode is a parsed pairing code.
type PairingCode struct {
	GatewayID string
	Secret    []byte
}

// NewPairingSecret returns 16 random bytes.
func NewPairingSecret() []byte {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// FormatPairingCode renders a pairing code.
func FormatPairingCode(gatewayID string, secret []byte) string {
	return pairPrefix + gatewayID + "." + strings.ToLower(b32.EncodeToString(secret))
}

// ParsePairingCode parses EC1.<gw>.<secret>.
func ParsePairingCode(s string) (*PairingCode, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, pairPrefix) {
		return nil, errors.New("pairing code: bad prefix")
	}
	parts := strings.Split(strings.TrimPrefix(s, pairPrefix), ".")
	if len(parts) != 2 || !strings.HasPrefix(parts[0], PrefixGateway) || len(parts[0]) != len(PrefixGateway)+idHashChars {
		return nil, errors.New("pairing code: bad format")
	}
	sec, err := b32.DecodeString(strings.ToUpper(parts[1]))
	if err != nil || len(sec) != 16 {
		return nil, errors.New("pairing code: bad secret")
	}
	return &PairingCode{GatewayID: parts[0], Secret: sec}, nil
}

// PairRequest is sent by a device (unsigned by device key; authenticated by the HMAC proof and
// self-signed with the device key to prove possession).
type PairRequest struct {
	Header
	DeviceSPKI string `json:"spki"` // base64url DER
	DeviceName string `json:"name"`
	Proof      string `json:"proof"` // base64url HMAC
}

// PairResult is signed by the gateway.
type PairResult struct {
	Header
	GatewaySPKI string   `json:"gw_spki"`
	Role        string   `json:"role"`
	Cameras     []string `json:"cameras"`
	ReqNonce    string   `json:"req_nonce"`
	Error       string   `json:"error,omitempty"`
}

// PairProof computes HMAC-SHA256(secret, domain|gw|dev|spki|nonce).
func PairProof(secret []byte, gatewayID, deviceID string, spki []byte, nonce string) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("eclipse-pair-v1\n"))
	m.Write([]byte(gatewayID + "\n" + deviceID + "\n"))
	m.Write(spki)
	m.Write([]byte("\n" + nonce))
	return m.Sum(nil)
}

// VerifyPairProof checks a proof in constant time.
func VerifyPairProof(secret []byte, gatewayID, deviceID string, spki []byte, nonce string, proof []byte) bool {
	return hmac.Equal(PairProof(secret, gatewayID, deviceID, spki, nonce), proof)
}
