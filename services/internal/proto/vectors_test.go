package proto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Cross-language test vectors (testdata/vectors.json) shared with the TypeScript and Dart
// clients. ECDSA signatures are randomized, so the file is generated once
// (ECLIPSE_REGEN_VECTORS=1) and afterwards only verified. Every other implementation must:
//   - derive the same id from spki,
//   - verify each stored signature over the documented signing input,
//   - reproduce the HMAC pair proof byte-for-byte.
// The keys are TEST KEYS derived from public labels; never use them for anything else.

type vectorKey struct {
	Label     string `json:"label"`
	Prefix    string `json:"prefix"`
	PKCS8B64  string `json:"pkcs8_b64"` // standard base64 DER PKCS#8
	SPKIB64U  string `json:"spki_b64url"`
	ID        string `json:"id"`
	DScalarHx string `json:"d_hex"`
}

type vectorEnvelope struct {
	Comment      string          `json:"comment"`
	Signer       string          `json:"signer"`
	PayloadJSON  string          `json:"payload_text"` // exact UTF-8 payload bytes
	Envelope     Envelope        `json:"envelope"`
	SigningInput string          `json:"signing_input_b64url"` // SigDomain || payload bytes
}

type vectorPair struct {
	SecretB64U  string `json:"secret_b64url"`
	Code        string `json:"code"`
	GatewayID   string `json:"gateway_id"`
	DeviceID    string `json:"device_id"`
	DeviceSPKI  string `json:"device_spki_b64url"`
	Nonce       string `json:"nonce"`
	MACInputB64 string `json:"mac_input_b64url"`
	ProofB64U   string `json:"proof_b64url"`
}

type vectorAuth struct {
	Kind      string `json:"kind"` // gateway | device
	Nonce     string `json:"nonce"`
	ID        string `json:"id"`
	TS        int64  `json:"ts"`
	MessageB  string `json:"message_b64url"`
	SigB64U   string `json:"sig_b64url"`
	SignerKey string `json:"signer"`
}

type vectorFile struct {
	Version     int              `json:"version"`
	Notes       []string         `json:"notes"`
	Keys        []vectorKey      `json:"keys"`
	Envelopes   []vectorEnvelope `json:"envelopes"`
	BadEnvelope []vectorEnvelope `json:"bad_envelopes"`
	Pair        vectorPair       `json:"pair"`
	Auth        []vectorAuth     `json:"auth"`
}

const vectorsPath = "testdata/vectors.json"

func deterministicKey(t *testing.T, label string) *ecdsa.PrivateKey {
	t.Helper()
	d := sha256.Sum256([]byte("eclipse-test-vector-key\n" + label))
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func genVectors(t *testing.T) *vectorFile {
	gk := deterministicKey(t, "gateway")
	dk := deterministicKey(t, "device")
	gw, _ := identityFromKey(PrefixGateway, gk)
	dev, _ := identityFromKey(PrefixDevice, dk)
	vf := &vectorFile{Version: 1, Notes: []string{
		"TEST KEYS ONLY. d = SHA-256('eclipse-test-vector-key\\n' + label).",
		"id = prefix + lowercase(base32-nopad(SHA-256(spki_der)))[:32].",
		"envelope.sig = P1363 r||s ECDSA-P256-SHA256 over 'eclipse-env-v1\\n' || base64url-decode(envelope.payload).",
		"pair proof = HMAC-SHA256(secret, 'eclipse-pair-v1\\n' || gw || '\\n' || dev || '\\n' || spki_der || '\\n' || nonce).",
		"pairing code = 'EC1.' + gw_id + '.' + lowercase(base32-nopad(secret)).",
		"auth messages: 'eclipse-gw-auth-v1\\n'|'eclipse-dev-auth-v1\\n' + nonce + '\\n' + id + '\\n' + decimal(ts).",
		"Verifiers MUST verify the signature over the exact payload bytes before parsing JSON.",
	}}
	for _, x := range []struct {
		label string
		id    *Identity
	}{{"gateway", gw}, {"device", dev}} {
		der, _ := x509.MarshalPKCS8PrivateKey(x.id.Key)
		prefix := PrefixGateway
		if x.label == "device" {
			prefix = PrefixDevice
		}
		d := make([]byte, 32)
		x.id.Key.D.FillBytes(d)
		vf.Keys = append(vf.Keys, vectorKey{Label: x.label, Prefix: prefix, PKCS8B64: base64.StdEncoding.EncodeToString(der),
			SPKIB64U: B64(x.id.SPKI), ID: x.id.ID, DScalarHx: hexs(d)})
	}
	offer := SessionOffer{Header: Header{Type: TypeSessionOffer, Gateway: gw.ID, Device: dev.ID, TS: 1796850000000, Nonce: "AAECAwQFBgcICQoLDA0ODw"},
		Camera: "CAM-01", Stream: "sub", Mode: ModeLive, SDP: "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\n"}
	answer := SessionAnswer{Header: Header{Type: TypeSessionAnswer, Gateway: gw.ID, Device: dev.ID, TS: 1796850000100, Nonce: "EBESExQVFhcYGRobHB0eHw"},
		SessionID: "s1-test", ReqNonce: offer.Nonce, SDP: "v=0\r\n"}
	unicode := map[string]any{"type": "rpc.request", "dev": dev.ID, "note": "Kamera ğüşiöç <&>  ", "ts": 1796850000200, "nonce": "ICEiIyQlJicoKSorLC0uLw"}
	for _, x := range []struct {
		c   string
		key *ecdsa.PrivateKey
		who string
		p   any
	}{{"session offer signed by device", dk, "device", offer}, {"session answer signed by gateway", gk, "gateway", answer},
		{"non-ASCII payload: the signature covers the raw bytes, do not re-serialize", dk, "device", unicode}} {
		env, err := Seal(x.key, x.p)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := UnB64(env.Payload)
		vf.Envelopes = append(vf.Envelopes, vectorEnvelope{Comment: x.c, Signer: x.who, PayloadJSON: string(raw), Envelope: *env,
			SigningInput: B64(append([]byte(SigDomain), raw...))})
	}
	good := vf.Envelopes[0]
	flipped := []byte(good.PayloadJSON)
	flipped = []byte(string(flipped[:len(flipped)-2]) + " }")
	vf.BadEnvelope = []vectorEnvelope{
		{Comment: "payload modified after signing (whitespace) -> must reject", Signer: "device", Envelope: Envelope{Payload: B64(flipped), Sig: good.Envelope.Sig}},
		{Comment: "valid device signature checked against gateway key -> must reject", Signer: "gateway", Envelope: good.Envelope},
	}
	sec := make([]byte, 16)
	for i := range sec {
		sec[i] = byte(i * 17)
	}
	nonce := "MDEyMzQ1Njc4OWFiY2RlZg"
	macIn := append([]byte("eclipse-pair-v1\n"+gw.ID+"\n"+dev.ID+"\n"), dev.SPKI...)
	macIn = append(macIn, []byte("\n"+nonce)...)
	vf.Pair = vectorPair{SecretB64U: B64(sec), Code: FormatPairingCode(gw.ID, sec), GatewayID: gw.ID, DeviceID: dev.ID,
		DeviceSPKI: B64(dev.SPKI), Nonce: nonce, MACInputB64: B64(macIn), ProofB64U: B64(PairProof(sec, gw.ID, dev.ID, dev.SPKI, nonce))}
	gmsg := GatewayAuthMessage("Y2hhbGxlbmdlLW5vbmNl", gw.ID, 1796850000300)
	gsig, _ := SignP1363(gk, gmsg)
	dmsg := DeviceAuthMessage("ZGV2aWNlLW5vbmNlLXh4", dev.ID, 1796850000400)
	dsig, _ := SignP1363(dk, dmsg)
	vf.Auth = []vectorAuth{
		{Kind: "gateway", Nonce: "Y2hhbGxlbmdlLW5vbmNl", ID: gw.ID, TS: 1796850000300, MessageB: B64(gmsg), SigB64U: B64(gsig), SignerKey: "gateway"},
		{Kind: "device", Nonce: "ZGV2aWNlLW5vbmNlLXh4", ID: dev.ID, TS: 1796850000400, MessageB: B64(dmsg), SigB64U: B64(dsig), SignerKey: "device"},
	}
	return vf
}

func hexs(b []byte) string {
	const h = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2], out[i*2+1] = h[c>>4], h[c&15]
	}
	return string(out)
}

func TestVectors(t *testing.T) {
	if os.Getenv("ECLIPSE_REGEN_VECTORS") == "1" {
		vf := genVectors(t)
		data, _ := json.MarshalIndent(vf, "", "  ")
		_ = os.MkdirAll(filepath.Dir(vectorsPath), 0o755)
		if err := os.WriteFile(vectorsPath, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Log("vectors regenerated")
	}
	data, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatalf("missing %s (run with ECLIPSE_REGEN_VECTORS=1 once): %v", vectorsPath, err)
	}
	var vf vectorFile
	if err := json.Unmarshal(data, &vf); err != nil {
		t.Fatal(err)
	}
	keys := map[string]*ecdsa.PrivateKey{}
	for _, k := range vf.Keys {
		der, _ := base64.StdEncoding.DecodeString(k.PKCS8B64)
		anyK, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			t.Fatal(err)
		}
		pk := anyK.(*ecdsa.PrivateKey)
		if !pk.Equal(deterministicKey(t, k.Label)) {
			t.Fatalf("%s: key is not the documented deterministic key", k.Label)
		}
		spki, _ := UnB64(k.SPKIB64U)
		if IDFromSPKI(k.Prefix, spki) != k.ID {
			t.Fatalf("%s: id mismatch", k.Label)
		}
		keys[k.Label] = pk
	}
	for _, e := range vf.Envelopes {
		raw, err := Open(&keys[e.Signer].PublicKey, &e.Envelope)
		if err != nil {
			t.Fatalf("%s: %v", e.Comment, err)
		}
		if string(raw) != e.PayloadJSON {
			t.Fatalf("%s: payload bytes differ", e.Comment)
		}
		in, _ := UnB64(e.SigningInput)
		sig, _ := UnB64(e.Envelope.Sig)
		if !VerifyP1363(&keys[e.Signer].PublicKey, in, sig) {
			t.Fatalf("%s: signing_input mismatch", e.Comment)
		}
	}
	for _, e := range vf.BadEnvelope {
		if _, err := Open(&keys[e.Signer].PublicKey, &e.Envelope); err == nil {
			t.Fatalf("bad envelope accepted: %s", e.Comment)
		}
	}
	p := vf.Pair
	sec, _ := UnB64(p.SecretB64U)
	spki, _ := UnB64(p.DeviceSPKI)
	pc, err := ParsePairingCode(p.Code)
	if err != nil || pc.GatewayID != p.GatewayID || string(pc.Secret) != string(sec) {
		t.Fatalf("pair code: %v", err)
	}
	if B64(PairProof(sec, p.GatewayID, p.DeviceID, spki, p.Nonce)) != p.ProofB64U {
		t.Fatal("pair proof mismatch")
	}
	for _, a := range vf.Auth {
		var msg []byte
		if a.Kind == "gateway" {
			msg = GatewayAuthMessage(a.Nonce, a.ID, a.TS)
		} else {
			msg = DeviceAuthMessage(a.Nonce, a.ID, a.TS)
		}
		if B64(msg) != a.MessageB {
			t.Fatalf("%s auth message mismatch", a.Kind)
		}
		sig, _ := UnB64(a.SigB64U)
		if !VerifyP1363(&keys[a.SignerKey].PublicKey, msg, sig) {
			t.Fatalf("%s auth sig", a.Kind)
		}
	}
}
