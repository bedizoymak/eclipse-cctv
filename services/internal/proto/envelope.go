package proto

import (
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Envelope carries a signed JSON payload. The signature covers
// SigDomain || payload-bytes, where payload-bytes are exactly the base64url-decoded Payload.
// Relays (cloud) forward envelopes unchanged; any modification breaks the signature.
type Envelope struct {
	Payload string `json:"payload"` // base64url (no padding) of the JSON payload
	Sig     string `json:"sig"`     // base64url (no padding) of the P1363 signature
}

// SigDomain separates envelope signatures from every other use of the keys.
const SigDomain = "eclipse-env-v1\n"

// Message types.
const (
	TypeSessionOffer  = "session.offer"
	TypeSessionAnswer = "session.answer"
	TypeSessionClose  = "session.close"
	TypePairRequest   = "pair.request"
	TypePairResult    = "pair.result"
	TypeRPCRequest    = "rpc.request"
)

// MaxClockSkew is the accepted difference between a signed timestamp and local time.
const MaxClockSkew = 60 * time.Second

var b64 = base64.RawURLEncoding

// B64 encodes bytes as base64url without padding.
func B64(b []byte) string { return b64.EncodeToString(b) }

// UnB64 decodes base64url without padding (also accepts padded input).
func UnB64(s string) ([]byte, error) {
	if b, err := b64.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

// NewNonce returns 16 random bytes, base64url encoded.
func NewNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return B64(b)
}

// Seal marshals payload, signs it with key and returns an envelope.
func Seal(key *ecdsa.PrivateKey, payload any) (*Envelope, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	sig, err := SignP1363(key, append([]byte(SigDomain), raw...))
	if err != nil {
		return nil, err
	}
	return &Envelope{Payload: B64(raw), Sig: B64(sig)}, nil
}

// ErrBadSignature is returned when an envelope signature does not verify.
var ErrBadSignature = errors.New("envelope: bad signature")

// Open verifies the envelope with pub and returns the raw payload bytes.
func Open(pub *ecdsa.PublicKey, env *Envelope) ([]byte, error) {
	if env == nil {
		return nil, errors.New("envelope: nil")
	}
	if len(env.Payload) > 256*1024 {
		return nil, errors.New("envelope: payload too large")
	}
	raw, err := UnB64(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("envelope: payload encoding: %w", err)
	}
	sig, err := UnB64(env.Sig)
	if err != nil {
		return nil, fmt.Errorf("envelope: sig encoding: %w", err)
	}
	if !VerifyP1363(pub, append([]byte(SigDomain), raw...), sig) {
		return nil, ErrBadSignature
	}
	return raw, nil
}

// PeekHeader decodes the unauthenticated header of an envelope (to find the signer key).
// Callers MUST verify with Open before trusting anything.
func PeekHeader(env *Envelope) (*Header, error) {
	raw, err := UnB64(env.Payload)
	if err != nil {
		return nil, err
	}
	var h Header
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, err
	}
	return &h, nil
}

// Header holds fields common to all signed payloads.
type Header struct {
	Type    string `json:"type"`
	Gateway string `json:"gw"`
	Device  string `json:"dev"`
	TS      int64  `json:"ts"` // unix milliseconds
	Nonce   string `json:"nonce"`
}

// CheckFresh validates the timestamp against now.
func (h *Header) CheckFresh(now time.Time) error {
	t := time.UnixMilli(h.TS)
	d := now.Sub(t)
	if d < 0 {
		d = -d
	}
	if d > MaxClockSkew {
		return fmt.Errorf("stale or future timestamp (skew %s)", d.Round(time.Second))
	}
	if len(h.Nonce) < 16 || len(h.Nonce) > 64 {
		return errors.New("invalid nonce")
	}
	return nil
}

// SessionOffer is signed by the device.
type SessionOffer struct {
	Header
	Camera string `json:"cam,omitempty"`    // live/playback
	Stream string `json:"stream,omitempty"` // "main" | "sub"
	Mode   string `json:"mode"`             // "live" | "playback" | "control"
	Rec    string `json:"rec,omitempty"`    // recording segment id (playback)
	SDP    string `json:"sdp"`
}

// SessionAnswer is signed by the gateway.
type SessionAnswer struct {
	Header
	SessionID string `json:"sid"`
	ReqNonce  string `json:"req_nonce"` // binds the answer to the offer
	SDP       string `json:"sdp"`
	Error     string `json:"error,omitempty"`
}

// SessionClose is signed by the device to end a session.
type SessionClose struct {
	Header
	SessionID string `json:"sid"`
}

// Session modes.
const (
	ModeLive     = "live"
	ModePlayback = "playback"
	ModeControl  = "control"
)

// Now returns unix milliseconds.
func Now() int64 { return time.Now().UnixMilli() }
