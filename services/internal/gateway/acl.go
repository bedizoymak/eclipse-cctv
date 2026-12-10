package gateway

import (
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"eclipse.local/cctv/internal/proto"
)

// Roles.
const (
	RoleAdmin  = "admin"
	RoleViewer = "viewer"
)

// Device is an entry in the gateway's authoritative ACL.
type Device struct {
	ID        string    `json:"id"`
	SPKI      string    `json:"spki"` // base64url DER
	Name      string    `json:"name"`
	Role      string    `json:"role"`
	Cameras   []string  `json:"cameras"` // ["*"] = all cameras
	AddedAt   time.Time `json:"added_at"`
	AddedBy   string    `json:"added_by"` // "pairing" | "cli" | device id
	Revoked   bool      `json:"revoked"`
	RevokedAt time.Time `json:"revoked_at,omitzero"`
	Suspended bool      `json:"suspended"` // set by cloud (deny-only); cleared only locally
	LastSeen  time.Time `json:"last_seen,omitzero"`
	pub       *ecdsa.PublicKey
}

// MayView reports whether the device may access camera.
func (d *Device) MayView(camera string) bool {
	if d.Revoked || d.Suspended {
		return false
	}
	return slices.Contains(d.Cameras, "*") || slices.Contains(d.Cameras, camera)
}

// Active reports whether the device is usable.
func (d *Device) Active() bool { return !d.Revoked && !d.Suspended }

type pendingPairing struct {
	secret   []byte
	role     string
	cameras  []string
	expires  time.Time
	failures int
}

// ACL is the persisted device list plus in-memory pairing codes.
type ACL struct {
	failWindow time.Time // pairing failure rate window (guarded by mu)
	failCount  int
	path       string
	mu         sync.Mutex
	devices    map[string]*Device
	pairings   map[string]*pendingPairing // key: base32 secret (lookup by trial)
	onRevoke   func(deviceID string)
	version    uint64
}

// LoadACL opens (or creates) the ACL file.
func LoadACL(path string) (*ACL, error) {
	a := &ACL{path: path, devices: map[string]*Device{}, pairings: map[string]*pendingPairing{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return a, a.saveLocked()
	}
	if err != nil {
		return nil, err
	}
	var list []*Device
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("acl: %w", err)
	}
	for _, d := range list {
		spki, err := proto.UnB64(d.SPKI)
		if err != nil {
			return nil, fmt.Errorf("acl %s: %w", d.ID, err)
		}
		if err := proto.VerifyIDMatchesSPKI(proto.PrefixDevice, d.ID, spki); err != nil {
			return nil, fmt.Errorf("acl %s: %w", d.ID, err)
		}
		if d.pub, err = proto.ParseSPKI(spki); err != nil {
			return nil, err
		}
		a.devices[d.ID] = d
	}
	return a, nil
}

// OnRevoke registers a callback invoked (outside the lock) when a device loses access.
func (a *ACL) OnRevoke(f func(string)) { a.onRevoke = f }

func (a *ACL) saveLocked() error {
	a.version++
	list := make([]*Device, 0, len(a.devices))
	for _, d := range a.devices {
		list = append(list, d)
	}
	slices.SortFunc(list, func(x, y *Device) int { return x.AddedAt.Compare(y.AddedAt) })
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(a.path), 0o700); err != nil {
		return err
	}
	tmp := a.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, a.path)
}

// Get returns a copy of a device and its public key.
func (a *ACL) Get(id string) (*Device, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	d, ok := a.devices[id]
	if !ok {
		return nil, false
	}
	c := *d
	c.Cameras = slices.Clone(d.Cameras)
	return &c, true
}

// PublicKey returns the device public key if the device is active.
func (a *ACL) PublicKey(id string) (*ecdsa.PublicKey, *Device, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	d, ok := a.devices[id]
	if !ok {
		return nil, nil, errors.New("device not paired with this gateway")
	}
	if d.Revoked {
		return nil, nil, errors.New("device revoked")
	}
	if d.Suspended {
		return nil, nil, errors.New("device suspended")
	}
	c := *d
	c.Cameras = slices.Clone(d.Cameras)
	return d.pub, &c, nil
}

// List returns all devices.
func (a *ACL) List() []Device {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]Device, 0, len(a.devices))
	for _, d := range a.devices {
		c := *d
		c.Cameras = slices.Clone(d.Cameras)
		out = append(out, c)
	}
	slices.SortFunc(out, func(x, y Device) int { return x.AddedAt.Compare(y.AddedAt) })
	return out
}

// Touch updates last-seen (persisted lazily: at most every 5 minutes).
func (a *ACL) Touch(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if d, ok := a.devices[id]; ok {
		save := time.Since(d.LastSeen) > 5*time.Minute
		d.LastSeen = time.Now().UTC()
		if save {
			_ = a.saveLocked()
		}
	}
}

// Add inserts a device (used by pairing and the CLI).
func (a *ACL) Add(spki []byte, name, role string, cameras []string, by string) (*Device, error) {
	if role != RoleAdmin && role != RoleViewer {
		return nil, errors.New("invalid role")
	}
	if len(cameras) == 0 {
		return nil, errors.New("camera list required")
	}
	pub, err := proto.ParseSPKI(spki)
	if err != nil {
		return nil, err
	}
	if len(name) > 64 {
		name = name[:64]
	}
	id := proto.IDFromSPKI(proto.PrefixDevice, spki)
	a.mu.Lock()
	defer a.mu.Unlock()
	if old, ok := a.devices[id]; ok && old.Revoked {
		return nil, errors.New("device was revoked; generate a new device key")
	}
	d := &Device{ID: id, SPKI: proto.B64(spki), Name: name, Role: role, Cameras: slices.Clone(cameras),
		AddedAt: time.Now().UTC(), AddedBy: by, pub: pub}
	a.devices[id] = d
	return d, a.saveLocked()
}

// Revoke permanently revokes a device and closes its sessions.
func (a *ACL) Revoke(id string) error {
	a.mu.Lock()
	d, ok := a.devices[id]
	if !ok {
		a.mu.Unlock()
		return errors.New("unknown device")
	}
	d.Revoked = true
	d.RevokedAt = time.Now().UTC()
	err := a.saveLocked()
	cb := a.onRevoke
	a.mu.Unlock()
	if cb != nil {
		cb(id)
	}
	return err
}

// Suspend is the cloud-initiated, deny-only revocation.
func (a *ACL) Suspend(id string) {
	a.mu.Lock()
	d, ok := a.devices[id]
	if ok && !d.Suspended {
		d.Suspended = true
		_ = a.saveLocked()
	}
	cb := a.onRevoke
	a.mu.Unlock()
	if ok && cb != nil {
		cb(id)
	}
}

// Unsuspend clears a cloud suspension (local CLI / admin RPC only).
func (a *ACL) Unsuspend(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	d, ok := a.devices[id]
	if !ok {
		return errors.New("unknown device")
	}
	d.Suspended = false
	return a.saveLocked()
}

// SetCameras changes a device's camera allowlist.
func (a *ACL) SetCameras(id string, cams []string) error {
	a.mu.Lock()
	d, ok := a.devices[id]
	if !ok {
		a.mu.Unlock()
		return errors.New("unknown device")
	}
	d.Cameras = slices.Clone(cams)
	err := a.saveLocked()
	cb := a.onRevoke
	a.mu.Unlock()
	if cb != nil {
		cb(id) // force re-authorisation of active sessions
	}
	return err
}

// Pairing policy.
const (
	PairingTTL         = 10 * time.Minute
	PairingMaxFailures = 5
)

// NewPairing creates a one-time pairing secret.
func (a *ACL) NewPairing(role string, cameras []string, ttl time.Duration) ([]byte, error) {
	if role != RoleAdmin && role != RoleViewer {
		return nil, errors.New("invalid role")
	}
	if ttl <= 0 || ttl > time.Hour {
		ttl = PairingTTL
	}
	sec := proto.NewPairingSecret()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.gcLocked()
	if len(a.pairings) >= 16 {
		return nil, errors.New("too many outstanding pairing codes")
	}
	a.pairings[string(sec)] = &pendingPairing{secret: sec, role: role, cameras: slices.Clone(cameras), expires: time.Now().Add(ttl)}
	return sec, nil
}

func (a *ACL) gcLocked() {
	for k, p := range a.pairings {
		if time.Now().After(p.expires) || p.failures >= PairingMaxFailures {
			delete(a.pairings, k)
		}
	}
}

// ErrPairingRejected is returned for any pairing failure (no oracle about which check failed).
var ErrPairingRejected = errors.New("pairing rejected")

// CompletePairing verifies a proof against outstanding codes and adds the device.
// Every outstanding code is tried in constant time per code; a failed attempt counts against
// all outstanding codes so that guessing is bounded globally.
func (a *ACL) CompletePairing(gatewayID, deviceID string, spki []byte, nonce string, proof []byte, name string) (*Device, error) {
	if err := proto.VerifyIDMatchesSPKI(proto.PrefixDevice, deviceID, spki); err != nil {
		return nil, ErrPairingRejected
	}
	a.mu.Lock()
	a.gcLocked()
	if now := time.Now(); now.Sub(a.failWindow) > time.Minute {
		a.failWindow, a.failCount = now, 0
	}
	if a.failCount >= PairingMaxFailures*4 { // ~20 failed proofs per minute, then pause pairing briefly
		a.mu.Unlock()
		return nil, ErrPairingRejected
	}
	var match *pendingPairing
	var matchKey string
	for k, p := range a.pairings {
		if proto.VerifyPairProof(p.secret, gatewayID, deviceID, spki, nonce, proof) {
			match, matchKey = p, k
		}
	}
	if match == nil {
		// Codes carry 128-bit secrets, so guessing is infeasible; failed proofs must not invalidate
		// legitimate codes (DoS, review 02 N-04). Failures are only rate-limited globally.
		a.failCount++
		a.mu.Unlock()
		return nil, ErrPairingRejected
	}
	delete(a.pairings, matchKey) // single use
	a.mu.Unlock()
	return a.Add(spki, name, match.role, match.cameras, "pairing")
}

// OutstandingPairings returns the number of valid pairing codes.
func (a *ACL) OutstandingPairings() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.gcLocked()
	return len(a.pairings)
}

// Version is a counter incremented on every persisted ACL change (in-process).
func (a *ACL) Version() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.version
}
