package gateway

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"eclipse.local/cctv/internal/proto"
)

func newACL(t *testing.T) (*ACL, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "data", "devices.json")
	a, err := LoadACL(p)
	if err != nil {
		t.Fatal(err)
	}
	return a, p
}

func devIdentity(t *testing.T) *proto.Identity {
	t.Helper()
	id, err := proto.NewIdentity(proto.PrefixDevice)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

type revokeRec struct {
	mu  sync.Mutex
	ids []string
}

func (r *revokeRec) cb(id string) { r.mu.Lock(); r.ids = append(r.ids, id); r.mu.Unlock() }
func (r *revokeRec) got() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.ids)
}

func pair(a *ACL, gw string, dev *proto.Identity, sec []byte) (*Device, error) {
	nonce := proto.NewNonce()
	proof := proto.PairProof(sec, gw, dev.ID, dev.SPKI, nonce)
	return a.CompletePairing(gw, dev.ID, dev.SPKI, nonce, proof, "test")
}

func TestMayView(t *testing.T) {
	cases := []struct {
		name string
		d    Device
		cam  string
		ok   bool
	}{
		{"wildcard", Device{Cameras: []string{"*"}}, "CAM-01", true},
		{"listed", Device{Cameras: []string{"CAM-01", "CAM-02"}}, "CAM-02", true},
		{"not listed", Device{Cameras: []string{"CAM-01"}}, "CAM-03", false},
		{"empty list", Device{}, "CAM-01", false},
		{"prefix is not match", Device{Cameras: []string{"CAM-0"}}, "CAM-01", false},
		{"case sensitive", Device{Cameras: []string{"cam-01"}}, "CAM-01", false},
		{"revoked wildcard", Device{Cameras: []string{"*"}, Revoked: true}, "CAM-01", false},
		{"suspended wildcard", Device{Cameras: []string{"*"}, Suspended: true}, "CAM-01", false},
	}
	for _, c := range cases {
		if got := c.d.MayView(c.cam); got != c.ok {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

func TestAddValidation(t *testing.T) {
	a, _ := newACL(t)
	d := devIdentity(t)
	if _, err := a.Add(d.SPKI, "x", "root", []string{"*"}, "cli"); err == nil {
		t.Error("invalid role accepted")
	}
	if _, err := a.Add(d.SPKI, "x", RoleViewer, nil, "cli"); err == nil {
		t.Error("empty camera list accepted")
	}
	if _, err := a.Add([]byte("junk"), "x", RoleViewer, []string{"*"}, "cli"); err == nil {
		t.Error("junk spki accepted")
	}
	dev, err := a.Add(d.SPKI, strings.Repeat("n", 100), RoleViewer, []string{"CAM-01"}, "cli")
	if err != nil {
		t.Fatal(err)
	}
	if dev.ID != d.ID || len(dev.Name) != 64 {
		t.Fatalf("id %s name len %d", dev.ID, len(dev.Name))
	}
	// returned copies must not alias internal state
	got, _ := a.Get(d.ID)
	got.Cameras[0] = "*"
	again, _ := a.Get(d.ID)
	if again.Cameras[0] != "CAM-01" {
		t.Fatal("Get returned aliased camera slice")
	}
}

func TestPairingSingleUse(t *testing.T) {
	a, _ := newACL(t)
	gw := "gw_" + strings.Repeat("a", 32)
	sec, err := a.NewPairing(RoleViewer, []string{"CAM-01"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	d1 := devIdentity(t)
	dev, err := pair(a, gw, d1, sec)
	if err != nil {
		t.Fatal(err)
	}
	if dev.Role != RoleViewer || !slices.Equal(dev.Cameras, []string{"CAM-01"}) || dev.AddedBy != "pairing" {
		t.Fatalf("paired device %+v", dev)
	}
	if a.OutstandingPairings() != 0 {
		t.Fatal("code not consumed")
	}
	if _, err := pair(a, gw, devIdentity(t), sec); !errors.Is(err, ErrPairingRejected) {
		t.Fatalf("code reused: %v", err)
	}
}

func TestPairingRejections(t *testing.T) {
	gw := "gw_" + strings.Repeat("a", 32)
	cases := []struct {
		name string
		run  func(a *ACL, sec []byte) error
	}{
		{"wrong secret", func(a *ACL, _ []byte) error {
			_, err := pair(a, gw, devIdentity(t), proto.NewPairingSecret())
			return err
		}},
		{"wrong gateway in proof", func(a *ACL, sec []byte) error {
			d := devIdentity(t)
			n := proto.NewNonce()
			p := proto.PairProof(sec, "gw_other", d.ID, d.SPKI, n)
			_, err := a.CompletePairing(gw, d.ID, d.SPKI, n, p, "x")
			return err
		}},
		{"device id not matching spki", func(a *ACL, sec []byte) error {
			d, o := devIdentity(t), devIdentity(t)
			n := proto.NewNonce()
			p := proto.PairProof(sec, gw, o.ID, d.SPKI, n)
			_, err := a.CompletePairing(gw, o.ID, d.SPKI, n, p, "x")
			return err
		}},
		{"proof for other nonce", func(a *ACL, sec []byte) error {
			d := devIdentity(t)
			p := proto.PairProof(sec, gw, d.ID, d.SPKI, proto.NewNonce())
			_, err := a.CompletePairing(gw, d.ID, d.SPKI, proto.NewNonce(), p, "x")
			return err
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, _ := newACL(t)
			sec, _ := a.NewPairing(RoleAdmin, []string{"*"}, 0)
			if err := c.run(a, sec); !errors.Is(err, ErrPairingRejected) {
				t.Fatalf("got %v", err)
			}
			if len(a.List()) != 0 {
				t.Fatal("device added despite rejection")
			}
		})
	}
}

func TestPairingExpiry(t *testing.T) {
	a, _ := newACL(t)
	sec, _ := a.NewPairing(RoleViewer, []string{"*"}, 20*time.Millisecond)
	time.Sleep(40 * time.Millisecond)
	if _, err := pair(a, "gw_"+strings.Repeat("a", 32), devIdentity(t), sec); !errors.Is(err, ErrPairingRejected) {
		t.Fatalf("expired code accepted: %v", err)
	}
	if a.OutstandingPairings() != 0 {
		t.Fatal("expired code not collected")
	}
	if _, err := a.NewPairing("owner", nil, 0); err == nil {
		t.Fatal("invalid role accepted")
	}
}

// Review 02 N-04: junk proofs must not burn legitimate codes (128-bit secrets make guessing
// infeasible), but a burst of failures pauses pairing for the rest of the minute.
func TestPairingJunkProofsDoNotBurnCodes(t *testing.T) {
	a, _ := newACL(t)
	gw := "gw_" + strings.Repeat("a", 32)
	sec, _ := a.NewPairing(RoleAdmin, []string{"*"}, 0)
	for i := 0; i < PairingMaxFailures; i++ {
		if _, err := pair(a, gw, devIdentity(t), proto.NewPairingSecret()); err == nil {
			t.Fatal("bad proof accepted")
		}
	}
	if _, err := pair(a, gw, devIdentity(t), sec); err != nil {
		t.Fatalf("legitimate code burned by junk proofs: %v", err)
	}
	if a.OutstandingPairings() != 0 {
		t.Fatal("code not single-use")
	}
}

func TestPairingFailureBurstPauses(t *testing.T) {
	a, _ := newACL(t)
	gw := "gw_" + strings.Repeat("a", 32)
	sec, _ := a.NewPairing(RoleAdmin, []string{"*"}, 0)
	for i := 0; i < PairingMaxFailures*4; i++ {
		_, _ = pair(a, gw, devIdentity(t), proto.NewPairingSecret())
	}
	if _, err := pair(a, gw, devIdentity(t), sec); !errors.Is(err, ErrPairingRejected) {
		t.Fatalf("pairing not paused after a failure burst: %v", err)
	}
	if a.OutstandingPairings() != 1 {
		t.Fatal("pause must not destroy outstanding codes")
	}
}

func TestPairingOutstandingCap(t *testing.T) {
	a, _ := newACL(t)
	for i := 0; i < 16; i++ {
		if _, err := a.NewPairing(RoleViewer, []string{"*"}, 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.NewPairing(RoleViewer, []string{"*"}, 0); err == nil {
		t.Fatal("more than 16 outstanding codes")
	}
}

func TestRevokeSuspend(t *testing.T) {
	a, _ := newACL(t)
	rec := &revokeRec{}
	a.OnRevoke(rec.cb)
	d := devIdentity(t)
	if _, err := a.Add(d.SPKI, "x", RoleViewer, []string{"*"}, "cli"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.PublicKey(d.ID); err != nil {
		t.Fatal(err)
	}
	v0 := a.Version()

	a.Suspend(d.ID)
	if _, _, err := a.PublicKey(d.ID); err == nil {
		t.Fatal("suspended device has a usable key")
	}
	if a.Version() <= v0 || !slices.Contains(rec.got(), d.ID) {
		t.Fatal("suspend did not persist / notify")
	}
	a.Suspend("dev_unknown") // no-op, no callback
	if slices.Contains(rec.got(), "dev_unknown") {
		t.Fatal("callback for unknown device")
	}
	if err := a.Unsuspend(d.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.PublicKey(d.ID); err != nil {
		t.Fatal("unsuspend did not restore access")
	}

	if err := a.SetCameras(d.ID, []string{"CAM-02"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := a.Get(d.ID); got.MayView("CAM-01") || !got.MayView("CAM-02") {
		t.Fatal("SetCameras not applied")
	}
	if n := len(rec.got()); n != 2 {
		t.Fatalf("SetCameras should force session re-authorisation (callbacks=%d)", n)
	}

	if err := a.Revoke(d.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.PublicKey(d.ID); err == nil {
		t.Fatal("revoked device has a usable key")
	}
	if len(rec.got()) != 3 {
		t.Fatal("revoke callback missing")
	}
	// a revoked key can never be re-added (must generate a new key)
	if _, err := a.Add(d.SPKI, "x", RoleAdmin, []string{"*"}, "cli"); err == nil {
		t.Fatal("revoked key re-added")
	}
	sec, _ := a.NewPairing(RoleAdmin, []string{"*"}, 0)
	if _, err := pair(a, "gw_"+strings.Repeat("a", 32), d, sec); err == nil {
		t.Fatal("revoked key re-paired")
	}
	// unsuspend must not resurrect a revoked device
	_ = a.Unsuspend(d.ID)
	if _, _, err := a.PublicKey(d.ID); err == nil {
		t.Fatal("unsuspend resurrected a revoked device")
	}
	for _, f := range []func() error{
		func() error { return a.Revoke("dev_x") },
		func() error { return a.Unsuspend("dev_x") },
		func() error { return a.SetCameras("dev_x", nil) },
	} {
		if f() == nil {
			t.Error("operation on unknown device succeeded")
		}
	}
}

func TestPersistence(t *testing.T) {
	a, p := newACL(t)
	d1, d2 := devIdentity(t), devIdentity(t)
	_, _ = a.Add(d1.SPKI, "one", RoleAdmin, []string{"*"}, "cli")
	_, _ = a.Add(d2.SPKI, "two", RoleViewer, []string{"CAM-01"}, "cli")
	_ = a.Revoke(d2.ID)
	a.Suspend(d1.ID)
	if fi, err := os.Stat(p); err != nil || (os.PathSeparator == '/' && fi.Mode().Perm()&0o077 != 0) {
		t.Fatalf("acl file perms: %v %v", fi, err)
	}
	b, err := LoadACL(p)
	if err != nil {
		t.Fatal(err)
	}
	g1, ok1 := b.Get(d1.ID)
	g2, ok2 := b.Get(d2.ID)
	if !ok1 || !ok2 || !g1.Suspended || g1.Role != RoleAdmin || !g2.Revoked || g2.Name != "two" {
		t.Fatalf("reload mismatch: %+v %+v", g1, g2)
	}
	if _, _, err := b.PublicKey(d2.ID); err == nil {
		t.Fatal("revoked after reload")
	}
	// pairing codes are memory-only
	_, _ = b.NewPairing(RoleViewer, []string{"*"}, 0)
	c, _ := LoadACL(p)
	if c.OutstandingPairings() != 0 {
		t.Fatal("pairing code persisted")
	}
}

func TestLoadRejectsTamperedFile(t *testing.T) {
	a, p := newACL(t)
	d1, d2 := devIdentity(t), devIdentity(t)
	_, _ = a.Add(d1.SPKI, "one", RoleAdmin, []string{"*"}, "cli")
	data, _ := os.ReadFile(p)
	// swap in another key under the same id: id no longer matches spki
	bad := strings.Replace(string(data), proto.B64(d1.SPKI), proto.B64(d2.SPKI), 1)
	_ = os.WriteFile(p, []byte(bad), 0o600)
	if _, err := LoadACL(p); err == nil {
		t.Fatal("ACL with id/spki mismatch loaded")
	}
	_ = os.WriteFile(p, []byte("{not json"), 0o600)
	if _, err := LoadACL(p); err == nil {
		t.Fatal("corrupt ACL loaded")
	}
}

func TestNonceCache(t *testing.T) {
	n := NewNonceCache(30 * time.Millisecond)
	if !n.Use("a") || n.Use("a") {
		t.Fatal("replay not detected")
	}
	if !n.Use("b") {
		t.Fatal("distinct key rejected")
	}
	time.Sleep(50 * time.Millisecond)
	if !n.Use("a") {
		t.Fatal("expired entry still blocks")
	}
}
