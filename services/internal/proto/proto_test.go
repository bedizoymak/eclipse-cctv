package proto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mustIdentity(t *testing.T, prefix string) *Identity {
	t.Helper()
	id, err := NewIdentity(prefix)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestIDFromSPKI(t *testing.T) {
	a := mustIdentity(t, PrefixGateway)
	b := mustIdentity(t, PrefixGateway)
	if !strings.HasPrefix(a.ID, "gw_") || len(a.ID) != 3+32 {
		t.Fatalf("bad gateway id %q", a.ID)
	}
	if a.ID != strings.ToLower(a.ID) {
		t.Fatalf("id must be lower case: %q", a.ID)
	}
	if a.ID == b.ID {
		t.Fatal("distinct keys produced same id")
	}
	d := mustIdentity(t, PrefixDevice)
	if !strings.HasPrefix(d.ID, "dev_") || len(d.ID) != 4+32 {
		t.Fatalf("bad device id %q", d.ID)
	}
	cases := []struct {
		name   string
		prefix string
		id     string
		spki   []byte
		ok     bool
	}{
		{"match", PrefixGateway, a.ID, a.SPKI, true},
		{"other key", PrefixGateway, a.ID, b.SPKI, false},
		{"wrong prefix", PrefixDevice, a.ID, a.SPKI, false},
		{"truncated id", PrefixGateway, a.ID[:len(a.ID)-1], a.SPKI, false},
		{"upper case id", PrefixGateway, strings.ToUpper(a.ID), a.SPKI, false},
		{"empty spki", PrefixGateway, a.ID, nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := VerifyIDMatchesSPKI(c.prefix, c.id, c.spki)
			if (err == nil) != c.ok {
				t.Fatalf("ok=%v err=%v", c.ok, err)
			}
		})
	}
}

func TestParseSPKIRejectsNonP256(t *testing.T) {
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	s384, _ := x509.MarshalPKIXPublicKey(&k384.PublicKey)
	rk, _ := rsa.GenerateKey(rand.Reader, 1024)
	srsa, _ := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	for name, spki := range map[string][]byte{"p384": s384, "rsa": srsa, "garbage": []byte("nope")} {
		if _, err := ParseSPKI(spki); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	id := mustIdentity(t, PrefixDevice)
	if _, err := ParseSPKI(id.SPKI); err != nil {
		t.Fatal(err)
	}
}

func TestLoadOrCreateIdentity(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sub", "gw.key")
	a, created, err := LoadOrCreateIdentity(PrefixGateway, p)
	if err != nil || !created {
		t.Fatalf("create: %v %v", created, err)
	}
	b, created, err := LoadOrCreateIdentity(PrefixGateway, p)
	if err != nil || created {
		t.Fatalf("load: %v %v", created, err)
	}
	if a.ID != b.ID {
		t.Fatal("reloaded identity differs")
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("key file too permissive: %v", fi.Mode())
	}
	bad := filepath.Join(dir, "bad.key")
	_ = os.WriteFile(bad, []byte("not pem"), 0o600)
	if _, _, err := LoadOrCreateIdentity(PrefixGateway, bad); err == nil {
		t.Fatal("invalid PEM accepted")
	}
}

func TestSignVerifyP1363(t *testing.T) {
	id := mustIdentity(t, PrefixDevice)
	other := mustIdentity(t, PrefixDevice)
	msg := []byte("hello")
	sig, err := id.Sign(msg)
	if err != nil || len(sig) != 64 {
		t.Fatalf("sig len %d err %v", len(sig), err)
	}
	flip := append([]byte(nil), sig...)
	flip[10] ^= 1
	cases := []struct {
		name string
		pub  *ecdsa.PublicKey
		msg  []byte
		sig  []byte
		ok   bool
	}{
		{"valid", &id.Key.PublicKey, msg, sig, true},
		{"other key", &other.Key.PublicKey, msg, sig, false},
		{"other msg", &id.Key.PublicKey, []byte("hellO"), sig, false},
		{"bit flip", &id.Key.PublicKey, msg, flip, false},
		{"short", &id.Key.PublicKey, msg, sig[:63], false},
		{"nil pub", nil, msg, sig, false},
		{"zero sig", &id.Key.PublicKey, msg, make([]byte, 64), false},
	}
	for _, c := range cases {
		if got := VerifyP1363(c.pub, c.msg, c.sig); got != c.ok {
			t.Errorf("%s: got %v want %v", c.name, got, c.ok)
		}
	}
}

func TestSealOpen(t *testing.T) {
	id := mustIdentity(t, PrefixDevice)
	other := mustIdentity(t, PrefixDevice)
	payload := SessionOffer{Header: Header{Type: TypeSessionOffer, Gateway: "gw_x", Device: id.ID, TS: Now(), Nonce: NewNonce()}, Camera: "CAM-01", Mode: ModeLive, SDP: "v=0"}
	env, err := Seal(id.Key, payload)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Open(&id.Key.PublicKey, env)
	if err != nil {
		t.Fatal(err)
	}
	var got SessionOffer
	if err := json.Unmarshal(raw, &got); err != nil || got.Camera != "CAM-01" || got.Device != id.ID {
		t.Fatalf("roundtrip mismatch: %+v %v", got, err)
	}
	h, err := PeekHeader(env)
	if err != nil || h.Type != TypeSessionOffer {
		t.Fatalf("peek: %+v %v", h, err)
	}

	// Payload modifications (re-encoded so only the content changes).
	tampered := strings.Replace(string(raw), "CAM-01", "CAM-02", 1)
	// Signature over the payload without the domain separator must not verify.
	noDomain, _ := SignP1363(id.Key, raw)
	sigFlip, _ := UnB64(env.Sig)
	sigFlip[0] ^= 0x80
	big := strings.Repeat("A", 256*1024+1)

	cases := []struct {
		name string
		pub  *ecdsa.PublicKey
		env  *Envelope
		want error
	}{
		{"nil", &id.Key.PublicKey, nil, nil},
		{"tampered payload", &id.Key.PublicKey, &Envelope{Payload: B64([]byte(tampered)), Sig: env.Sig}, ErrBadSignature},
		{"tampered sig", &id.Key.PublicKey, &Envelope{Payload: env.Payload, Sig: B64(sigFlip)}, ErrBadSignature},
		{"wrong key", &other.Key.PublicKey, env, ErrBadSignature},
		{"no domain separation", &id.Key.PublicKey, &Envelope{Payload: env.Payload, Sig: B64(noDomain)}, ErrBadSignature},
		{"oversize", &id.Key.PublicKey, &Envelope{Payload: big, Sig: env.Sig}, nil},
		{"bad b64 payload", &id.Key.PublicKey, &Envelope{Payload: "!!!", Sig: env.Sig}, nil},
		{"bad b64 sig", &id.Key.PublicKey, &Envelope{Payload: env.Payload, Sig: "!!!"}, nil},
		{"empty sig", &id.Key.PublicKey, &Envelope{Payload: env.Payload, Sig: ""}, ErrBadSignature},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Open(c.pub, c.env)
			if err == nil {
				t.Fatal("accepted")
			}
			if c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("err %v, want %v", err, c.want)
			}
		})
	}
}

func TestCheckFresh(t *testing.T) {
	now := time.Now().Truncate(time.Millisecond) // timestamps are carried in ms
	nonce := NewNonce()
	cases := []struct {
		name  string
		ts    time.Time
		nonce string
		ok    bool
	}{
		{"now", now, nonce, true},
		{"59s past", now.Add(-59 * time.Second), nonce, true},
		{"59s future", now.Add(59 * time.Second), nonce, true},
		{"exactly 60s", now.Add(-60 * time.Second), nonce, true},
		{"61s past", now.Add(-61 * time.Second), nonce, false},
		{"61s future", now.Add(61 * time.Second), nonce, false},
		{"zero ts", time.UnixMilli(0), nonce, false},
		{"short nonce", now, "abc", false},
		{"empty nonce", now, "", false},
		{"long nonce", now, strings.Repeat("a", 65), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := Header{TS: c.ts.UnixMilli(), Nonce: c.nonce}
			if err := h.CheckFresh(now); (err == nil) != c.ok {
				t.Fatalf("ok=%v err=%v", c.ok, err)
			}
		})
	}
	if n := NewNonce(); len(n) != 22 || n == NewNonce() {
		t.Fatalf("nonce %q", n)
	}
}

func TestPairingCode(t *testing.T) {
	gw := mustIdentity(t, PrefixGateway)
	sec := NewPairingSecret()
	code := FormatPairingCode(gw.ID, sec)
	pc, err := ParsePairingCode("  " + code + "\n")
	if err != nil || pc.GatewayID != gw.ID || string(pc.Secret) != string(sec) {
		t.Fatalf("parse: %+v %v", pc, err)
	}
	if _, err := ParsePairingCode(strings.ToUpper(code[:4]) + code[4:]); err != nil {
		t.Fatalf("prefix is already upper case: %v", err)
	}
	secPart := code[strings.LastIndex(code, ".")+1:]
	bad := []string{
		"",
		"EC2." + gw.ID + "." + secPart,
		"ec1." + gw.ID + "." + secPart,
		"EC1." + gw.ID,
		"EC1." + gw.ID + "." + secPart + ".x",
		"EC1.dev_" + gw.ID[3:] + "." + secPart,
		"EC1." + gw.ID[:len(gw.ID)-1] + "." + secPart,
		"EC1." + gw.ID + "." + secPart[:len(secPart)-2],
		"EC1." + gw.ID + "." + secPart + "aa",
		"EC1." + gw.ID + ".!!!!!!!!!!!!!!!!!!!!!!!!!!",
	}
	for _, b := range bad {
		if _, err := ParsePairingCode(b); err == nil {
			t.Errorf("accepted %q", b)
		}
	}
}

func TestPairProof(t *testing.T) {
	gw := mustIdentity(t, PrefixGateway)
	dev := mustIdentity(t, PrefixDevice)
	dev2 := mustIdentity(t, PrefixDevice)
	sec := NewPairingSecret()
	nonce := NewNonce()
	proof := PairProof(sec, gw.ID, dev.ID, dev.SPKI, nonce)
	if !VerifyPairProof(sec, gw.ID, dev.ID, dev.SPKI, nonce, proof) {
		t.Fatal("valid proof rejected")
	}
	cases := map[string]func() bool{
		"secret":  func() bool { return VerifyPairProof(NewPairingSecret(), gw.ID, dev.ID, dev.SPKI, nonce, proof) },
		"gateway": func() bool { return VerifyPairProof(sec, "gw_other", dev.ID, dev.SPKI, nonce, proof) },
		"device":  func() bool { return VerifyPairProof(sec, gw.ID, dev2.ID, dev.SPKI, nonce, proof) },
		"spki":    func() bool { return VerifyPairProof(sec, gw.ID, dev.ID, dev2.SPKI, nonce, proof) },
		"nonce":   func() bool { return VerifyPairProof(sec, gw.ID, dev.ID, dev.SPKI, NewNonce(), proof) },
		"proof":   func() bool { return VerifyPairProof(sec, gw.ID, dev.ID, dev.SPKI, nonce, proof[:31]) },
		"empty":   func() bool { return VerifyPairProof(sec, gw.ID, dev.ID, dev.SPKI, nonce, nil) },
		// field-boundary ambiguity: moving a char between gw and dev must change the MAC
		"boundary": func() bool {
			return VerifyPairProof(sec, gw.ID+"\n"+dev.ID[:1], dev.ID[1:], dev.SPKI, nonce, proof)
		},
	}
	for name, f := range cases {
		if f() {
			t.Errorf("mismatch on %s accepted", name)
		}
	}
}

func TestAuthMessagesDomainSeparated(t *testing.T) {
	d := DeviceAuthMessage("n", "dev_x", 42)
	if string(d) != "eclipse-dev-auth-v1\nn\ndev_x\n42" {
		t.Fatalf("device auth message %q", d)
	}
	if string(DeviceAuthMessage("n", "dev_x", -7)) != "eclipse-dev-auth-v1\nn\ndev_x\n-7" {
		t.Fatal("negative ts encoding")
	}
	if string(DeviceAuthMessage("n", "dev_x", 0)) != "eclipse-dev-auth-v1\nn\ndev_x\n0" {
		t.Fatal("zero ts encoding")
	}
}
