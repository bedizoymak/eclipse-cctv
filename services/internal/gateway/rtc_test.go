package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pion/webrtc/v4"

	"eclipse.local/cctv/internal/client"
	"eclipse.local/cctv/internal/proto"
	"eclipse.local/cctv/internal/recording"
)

// ---------- harness ----------

type harness struct {
	t   *testing.T
	g   *Gateway
	rtc *RTC
}

func newHarness(t *testing.T, mut ...func(*Config)) *harness {
	t.Helper()
	dir := t.TempDir()
	cfg := &Config{
		DataDir: filepath.Join(dir, "data"), KeysDir: filepath.Join(dir, "keys"), RecordingsDir: filepath.Join(dir, "rec"),
		SecretsDir: filepath.Join(dir, "secrets"), MaxSessions: 64, SessionMaxMin: 5, SegmentSeconds: 30,
		Cameras: []CameraConfig{
			{ID: "CAM-01", Host: "127.0.0.1", RTSPPort: 1, Enabled: true, Synthetic: true},
			{ID: "CAM-02", Host: "127.0.0.1", RTSPPort: 1, Enabled: true, Synthetic: true},
			{ID: "CAM-OFF", Host: "127.0.0.1", RTSPPort: 1, Enabled: false},
		},
	}
	for _, m := range mut {
		m(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	g, err := New(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRTC(g)
	if err != nil {
		t.Fatal(err)
	}
	g.rtc = r
	g.ACL.OnRevoke(func(id string) { r.CloseDevice(id, "device access changed") })
	t.Cleanup(func() {
		r.CloseAll("test end")
		g.mu.Lock()
		for _, s := range g.sources {
			s.Shutdown()
		}
		g.mu.Unlock()
		_ = g.Events.Close()
	})
	return &harness{t: t, g: g, rtc: r}
}

func (h *harness) device(role string, cams ...string) *proto.Identity {
	h.t.Helper()
	id := devIdentity(h.t)
	if _, err := h.g.ACL.Add(id.SPKI, "test-"+role, role, cams, "cli"); err != nil {
		h.t.Fatal(err)
	}
	return id
}

var (
	sdpOnce   sync.Once
	sdpVideo  string
	sdpData   string
	sdpErrMsg string
)

// realOffers produces genuine Pion offers (recvonly video / data channel only).
func realOffers(t *testing.T) (video, data string) {
	sdpOnce.Do(func() {
		mk := func(f func(pc *webrtc.PeerConnection) error) string {
			pc, err := webrtc.NewPeerConnection(webrtc.Configuration{})
			if err != nil {
				sdpErrMsg = err.Error()
				return ""
			}
			defer pc.Close()
			if err := f(pc); err != nil {
				sdpErrMsg = err.Error()
				return ""
			}
			o, err := pc.CreateOffer(nil)
			if err != nil {
				sdpErrMsg = err.Error()
				return ""
			}
			g := webrtc.GatheringCompletePromise(pc)
			_ = pc.SetLocalDescription(o)
			select {
			case <-g:
			case <-time.After(5 * time.Second):
			}
			return pc.LocalDescription().SDP
		}
		sdpVideo = mk(func(pc *webrtc.PeerConnection) error {
			_, err := pc.AddTransceiverFromKind(webrtc.RTPCodecTypeVideo, webrtc.RTPTransceiverInit{Direction: webrtc.RTPTransceiverDirectionRecvonly})
			return err
		})
		sdpData = mk(func(pc *webrtc.PeerConnection) error { _, err := pc.CreateDataChannel("rpc", nil); return err })
	})
	if sdpVideo == "" || sdpData == "" {
		t.Fatalf("cannot build offers: %s", sdpErrMsg)
	}
	return sdpVideo, sdpData
}

func (h *harness) offer(dev *proto.Identity, mode, cam, stream string, mut func(*proto.SessionOffer)) *proto.Envelope {
	h.t.Helper()
	video, data := realOffers(h.t)
	sdp := video
	if mode == proto.ModeControl {
		sdp = data
	}
	off := proto.SessionOffer{Header: proto.Header{Type: proto.TypeSessionOffer, Gateway: h.g.ID.ID, Device: dev.ID, TS: proto.Now(), Nonce: proto.NewNonce()},
		Camera: cam, Stream: stream, Mode: mode, SDP: sdp}
	if mut != nil {
		mut(&off)
	}
	env, err := proto.Seal(dev.Key, off)
	if err != nil {
		h.t.Fatal(err)
	}
	return env
}

func (h *harness) verifyAnswer(env *proto.Envelope, offerEnv *proto.Envelope, dev *proto.Identity) proto.SessionAnswer {
	h.t.Helper()
	raw, err := proto.Open(&h.g.ID.Key.PublicKey, env)
	if err != nil {
		h.t.Fatalf("answer signature: %v", err)
	}
	var ans proto.SessionAnswer
	_ = json.Unmarshal(raw, &ans)
	ohdr, _ := proto.PeekHeader(offerEnv)
	if ans.Type != proto.TypeSessionAnswer || ans.ReqNonce != ohdr.Nonce || ans.Device != dev.ID || ans.Gateway != h.g.ID.ID || ans.SessionID == "" {
		h.t.Fatalf("answer not bound to offer: %+v", ans.Header)
	}
	if err := ans.CheckFresh(time.Now()); err != nil {
		h.t.Fatal(err)
	}
	if !strings.Contains(ans.SDP, "a=fingerprint:sha-256") {
		h.t.Fatal("answer SDP lacks DTLS fingerprint")
	}
	return ans
}

func (h *harness) securityActions() map[string]int {
	out := map[string]int{}
	for _, e := range h.g.Events.ListSecurity(500) {
		out[e.Action]++
	}
	return out
}

func writeRecording(t *testing.T, g *Gateway, cam string, frames int) string {
	t.Helper()
	start := time.Now().Add(-time.Minute).Truncate(time.Millisecond)
	w, err := recording.Create(g.Cfg.RecordingsDir, cam, start, g.RecKeys.Recipient)
	if err != nil {
		t.Fatal(err)
	}
	sps := []byte{0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f, 0xda, 0x01, 0x40, 0x16, 0xe8}
	pps := []byte{0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80}
	for i := 0; i < frames; i++ {
		var au []byte
		key := i%10 == 0
		if key {
			au = append(append(append(au, sps...), pps...), 0, 0, 0, 1, 0x65)
		} else {
			au = append(au, 0, 0, 0, 1, 0x41)
		}
		au = append(au, []byte(strings.Repeat(strconv.Itoa(i%10), 2500))...) // forces FU-A fragmentation
		if err := w.WriteAU(time.Duration(i*40)*time.Millisecond, key, au); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return cam + "/" + strconv.FormatInt(start.UnixMilli(), 10)
}

// ---------- SDP policy ----------

func TestCheckOfferSDP(t *testing.T) {
	video, data := realOffers(t)
	audio := video + "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=recvonly\r\na=mid:9\r\na=rtpmap:111 opus/48000/2\r\n"
	both := video + data[strings.Index(data, "m=application"):]
	cases := []struct {
		name, mode, sdp string
		ok              bool
	}{
		{"live recvonly video", proto.ModeLive, video, true},
		{"playback recvonly video", proto.ModePlayback, video, true},
		{"control datachannel", proto.ModeControl, data, true},
		{"live sendrecv", proto.ModeLive, strings.ReplaceAll(video, "a=recvonly", "a=sendrecv"), false},
		{"live sendonly", proto.ModeLive, strings.ReplaceAll(video, "a=recvonly", "a=sendonly"), false},
		{"live with audio", proto.ModeLive, audio, false},
		{"live with datachannel", proto.ModeLive, both, false},
		{"live given datachannel only", proto.ModeLive, data, false},
		{"control given video", proto.ModeControl, video, false},
		{"control with video too", proto.ModeControl, both, false},
		{"garbage", proto.ModeLive, "hello", false},
		{"empty", proto.ModeLive, "", false},
		{"two video lines", proto.ModeLive, video + video[strings.Index(video, "m=video"):], false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := checkOfferSDP(c.mode, c.sdp); (err == nil) != c.ok {
				t.Fatalf("ok=%v err=%v", c.ok, err)
			}
		})
	}
}

// An m=video line without any direction attribute defaults to sendrecv (RFC 8866 §6.7).
func TestCheckOfferSDPImplicitSendrecv(t *testing.T) {
	video, _ := realOffers(t)
	implicit := strings.ReplaceAll(video, "a=recvonly\r\n", "")
	if strings.Contains(implicit, "recvonly") {
		t.Fatal("test setup")
	}
	if err := checkOfferSDP(proto.ModeLive, implicit); err == nil {
		t.Fatal("regression: video m-line without direction attribute (implicit sendrecv) is accepted; gateway never reads inbound media, so impact is limited to an unused inbound track")
	}
}

// ---------- HandleOffer security paths ----------

func TestHandleOfferRejections(t *testing.T) {
	h := newHarness(t)
	viewer := h.device(RoleViewer, "CAM-01")
	revoked := h.device(RoleAdmin, "*")
	_ = h.g.ACL.Revoke(revoked.ID)
	suspended := h.device(RoleAdmin, "*")
	h.g.ACL.Suspend(suspended.ID)
	stranger := devIdentity(t)
	other := h.device(RoleViewer, "*")
	video, data := realOffers(t)

	ctx := context.Background()
	cases := []struct {
		name string
		env  func() *proto.Envelope
		want error // nil = any error
	}{
		{"unknown device", func() *proto.Envelope { return h.offer(stranger, proto.ModeLive, "CAM-01", "sub", nil) }, ErrUnauthorized},
		{"revoked device", func() *proto.Envelope { return h.offer(revoked, proto.ModeLive, "CAM-01", "sub", nil) }, ErrUnauthorized},
		{"suspended device", func() *proto.Envelope { return h.offer(suspended, proto.ModeLive, "CAM-01", "sub", nil) }, ErrUnauthorized},
		{"signed by other paired key", func() *proto.Envelope {
			env := h.offer(other, proto.ModeLive, "CAM-01", "sub", func(o *proto.SessionOffer) { o.Device = viewer.ID })
			return env
		}, ErrUnauthorized},
		{"payload modified in transit", func() *proto.Envelope {
			env := h.offer(viewer, proto.ModeLive, "CAM-01", "sub", nil)
			raw, _ := proto.UnB64(env.Payload)
			env.Payload = proto.B64([]byte(strings.Replace(string(raw), `"stream":"sub"`, `"stream":"main"`, 1)))
			return env
		}, ErrUnauthorized},
		{"garbage payload", func() *proto.Envelope { return &proto.Envelope{Payload: "!!", Sig: "x"} }, ErrUnauthorized},
		{"wrong message type", func() *proto.Envelope {
			return h.offer(viewer, proto.ModeLive, "CAM-01", "sub", func(o *proto.SessionOffer) { o.Type = proto.TypeSessionClose })
		}, ErrUnauthorized},
		{"addressed to other gateway", func() *proto.Envelope {
			return h.offer(viewer, proto.ModeLive, "CAM-01", "sub", func(o *proto.SessionOffer) { o.Gateway = "gw_" + strings.Repeat("b", 32) })
		}, ErrUnauthorized},
		{"stale timestamp", func() *proto.Envelope {
			return h.offer(viewer, proto.ModeLive, "CAM-01", "sub", func(o *proto.SessionOffer) { o.TS -= 120_000 })
		}, ErrReplay},
		{"future timestamp", func() *proto.Envelope {
			return h.offer(viewer, proto.ModeLive, "CAM-01", "sub", func(o *proto.SessionOffer) { o.TS += 120_000 })
		}, ErrReplay},
		{"short nonce", func() *proto.Envelope {
			return h.offer(viewer, proto.ModeLive, "CAM-01", "sub", func(o *proto.SessionOffer) { o.Nonce = "x" })
		}, ErrReplay},
		{"camera not in allowlist", func() *proto.Envelope { return h.offer(viewer, proto.ModeLive, "CAM-02", "sub", nil) }, ErrUnauthorized},
		{"playback camera not in allowlist", func() *proto.Envelope { return h.offer(viewer, proto.ModePlayback, "CAM-02", "", nil) }, ErrUnauthorized},
		{"unknown camera", func() *proto.Envelope { return h.offer(other, proto.ModeLive, "CAM-99", "sub", nil) }, nil},
		{"disabled camera", func() *proto.Envelope { return h.offer(other, proto.ModeLive, "CAM-OFF", "sub", nil) }, nil},
		{"empty camera (wildcard device)", func() *proto.Envelope { return h.offer(other, proto.ModePlayback, "", "", nil) }, nil},
		{"invalid mode", func() *proto.Envelope { return h.offer(other, "admin", "CAM-01", "sub", nil) }, nil},
		{"live offer carrying datachannel", func() *proto.Envelope {
			return h.offer(viewer, proto.ModeLive, "CAM-01", "sub", func(o *proto.SessionOffer) { o.SDP = data })
		}, nil},
		{"control offer carrying video", func() *proto.Envelope {
			return h.offer(viewer, proto.ModeControl, "", "", func(o *proto.SessionOffer) { o.SDP = video })
		}, nil},
		{"invalid stream", func() *proto.Envelope { return h.offer(viewer, proto.ModeLive, "CAM-01", "4k", nil) }, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ans, err := h.rtc.HandleOffer(ctx, c.env(), nil)
			if err == nil || ans != nil {
				t.Fatal("offer accepted")
			}
			if c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("err %v, want %v", err, c.want)
			}
		})
	}
	if n := len(h.rtc.Sessions()); n != 0 {
		t.Fatalf("%d sessions left after rejected offers", n)
	}
	acts := h.securityActions()
	for _, a := range []string{"session_rejected", "session_bad_signature", "session_stale", "camera_denied", "session_unknown_camera", "session_bad_sdp"} {
		if acts[a] == 0 {
			t.Errorf("security event %q not recorded (%v)", a, acts)
		}
	}
}

func TestHandleOfferAcceptAndReplay(t *testing.T) {
	h := newHarness(t)
	viewer := h.device(RoleViewer, "CAM-01")
	env := h.offer(viewer, proto.ModeControl, "", "", nil)
	ans, err := h.rtc.HandleOffer(context.Background(), env, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := h.verifyAnswer(ans, env, viewer)
	if len(h.rtc.Sessions()) != 1 {
		t.Fatal("session not registered")
	}
	// exact replay of a valid offer
	if _, err := h.rtc.HandleOffer(context.Background(), env, nil); !errors.Is(err, ErrReplay) {
		t.Fatalf("replayed offer: %v", err)
	}
	// live offer for an allowed camera is answered (source connects lazily)
	env2 := h.offer(viewer, proto.ModeLive, "CAM-01", "sub", nil)
	ans2, err := h.rtc.HandleOffer(context.Background(), env2, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.verifyAnswer(ans2, env2, viewer)
	if h.securityActions()["session_replay"] == 0 {
		t.Error("replay not logged")
	}

	// session.close: by another device -> ignored; by owner -> closes; replay -> rejected
	other := h.device(RoleAdmin, "*")
	mkClose := func(dev *proto.Identity, sid string) *proto.Envelope {
		env, _ := proto.Seal(dev.Key, proto.SessionClose{Header: proto.Header{Type: proto.TypeSessionClose, Gateway: h.g.ID.ID, Device: dev.ID, TS: proto.Now(), Nonce: proto.NewNonce()}, SessionID: sid})
		return env
	}
	if err := h.rtc.HandleClose(mkClose(other, a.SessionID)); err != nil {
		t.Fatal(err)
	}
	if len(h.rtc.Sessions()) != 2 {
		t.Fatal("another device closed a foreign session")
	}
	cl := mkClose(viewer, a.SessionID)
	if err := h.rtc.HandleClose(cl); err != nil {
		t.Fatal(err)
	}
	if len(h.rtc.Sessions()) != 1 {
		t.Fatal("owner close did not close the session")
	}
	if err := h.rtc.HandleClose(cl); !errors.Is(err, ErrReplay) {
		t.Fatalf("replayed close: %v", err)
	}
	forged := mkClose(viewer, a.SessionID)
	forged.Sig = mkClose(other, a.SessionID).Sig
	if err := h.rtc.HandleClose(forged); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("forged close: %v", err)
	}
}

func TestRevocationClosesSessions(t *testing.T) {
	h := newHarness(t)
	victim := h.device(RoleViewer, "*")
	bystander := h.device(RoleViewer, "*")
	for _, d := range []*proto.Identity{victim, victim, bystander} {
		if _, err := h.rtc.HandleOffer(context.Background(), h.offer(d, proto.ModeControl, "", "", nil), nil); err != nil {
			t.Fatal(err)
		}
	}
	count := func(id string) int {
		n := 0
		ss := h.rtc.Sessions()
		for i := range ss {
			if ss[i].Device == id {
				n++
			}
		}
		return n
	}
	if count(victim.ID) != 2 {
		t.Fatal("setup")
	}
	h.g.ACL.Suspend(victim.ID) // cloud-initiated deny
	if count(victim.ID) != 0 || count(bystander.ID) != 1 {
		t.Fatalf("suspend: victim=%d bystander=%d", count(victim.ID), count(bystander.ID))
	}
	_ = h.g.ACL.Unsuspend(victim.ID)
	if _, err := h.rtc.HandleOffer(context.Background(), h.offer(victim, proto.ModeControl, "", "", nil), nil); err != nil {
		t.Fatal(err)
	}
	_ = h.g.ACL.SetCameras(victim.ID, []string{"CAM-02"}) // allowlist change forces re-auth
	if count(victim.ID) != 0 {
		t.Fatal("allowlist change kept sessions open")
	}
	if _, err := h.rtc.HandleOffer(context.Background(), h.offer(victim, proto.ModeControl, "", "", nil), nil); err != nil {
		t.Fatal(err)
	}
	_ = h.g.ACL.Revoke(victim.ID)
	if count(victim.ID) != 0 {
		t.Fatal("revoke kept sessions open")
	}
	// RPC from a still-open data channel after revocation is refused (ACL re-checked per call)
	var r rpcResp
	_ = json.Unmarshal(h.g.HandleRPC(victim.ID, []byte(`{"id":1,"method":"gateway.info"}`)), &r)
	if r.Error != "forbidden" {
		t.Fatalf("revoked device RPC: %+v", r)
	}
}

func TestSessionLimits(t *testing.T) {
	t.Run("playback", func(t *testing.T) {
		h := newHarness(t)
		dev := h.device(RoleAdmin, "*")
		rec := writeRecording(t, h.g, "CAM-01", 5)
		for i := 0; i < maxPlaybackSessions; i++ {
			if _, err := h.rtc.HandleOffer(context.Background(), h.offer(dev, proto.ModePlayback, "CAM-01", "", func(o *proto.SessionOffer) { o.Rec = rec }), nil); err != nil {
				t.Fatalf("playback %d: %v", i, err)
			}
		}
		_, err := h.rtc.HandleOffer(context.Background(), h.offer(dev, proto.ModePlayback, "CAM-01", "", func(o *proto.SessionOffer) { o.Rec = rec }), nil)
		if !errors.Is(err, ErrBusy) {
			t.Fatalf("5th playback: %v", err)
		}
	})
	t.Run("main per device", func(t *testing.T) {
		h := newHarness(t)
		dev := h.device(RoleAdmin, "*")
		for i := 0; i < maxMainPerDevice; i++ {
			if _, err := h.rtc.HandleOffer(context.Background(), h.offer(dev, proto.ModeLive, "CAM-01", "main", nil), nil); err != nil {
				t.Fatalf("main %d: %v", i, err)
			}
		}
		if _, err := h.rtc.HandleOffer(context.Background(), h.offer(dev, proto.ModeLive, "CAM-02", "main", nil), nil); !errors.Is(err, ErrBusy) {
			t.Fatalf("5th main: %v", err)
		}
		if _, err := h.rtc.HandleOffer(context.Background(), h.offer(dev, proto.ModeLive, "CAM-02", "sub", nil), nil); err != nil {
			t.Fatalf("sub stream must still be allowed: %v", err)
		}
		other := h.device(RoleAdmin, "*")
		if _, err := h.rtc.HandleOffer(context.Background(), h.offer(other, proto.ModeLive, "CAM-01", "main", nil), nil); err != nil {
			t.Fatalf("limit must be per device: %v", err)
		}
	})
	t.Run("per device", func(t *testing.T) {
		h := newHarness(t)
		dev := h.device(RoleAdmin, "*")
		for i := 0; i < maxSessionsPerDevice; i++ {
			if _, err := h.rtc.HandleOffer(context.Background(), h.offer(dev, proto.ModeControl, "", "", nil), nil); err != nil {
				t.Fatalf("session %d: %v", i, err)
			}
		}
		if _, err := h.rtc.HandleOffer(context.Background(), h.offer(dev, proto.ModeControl, "", "", nil), nil); !errors.Is(err, ErrBusy) {
			t.Fatalf("over per-device limit: %v", err)
		}
	})
	t.Run("global", func(t *testing.T) {
		h := newHarness(t, func(c *Config) { c.MaxSessions = 2 })
		a, b := h.device(RoleAdmin, "*"), h.device(RoleAdmin, "*")
		for _, d := range []*proto.Identity{a, b} {
			if _, err := h.rtc.HandleOffer(context.Background(), h.offer(d, proto.ModeControl, "", "", nil), nil); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := h.rtc.HandleOffer(context.Background(), h.offer(a, proto.ModeControl, "", "", nil), nil); !errors.Is(err, ErrBusy) {
			t.Fatalf("over global limit: %v", err)
		}
	})
}

// ---------- RPC authorisation ----------

func TestRPCAuthorization(t *testing.T) {
	h := newHarness(t)
	admin := h.device(RoleAdmin, "*")
	viewer := h.device(RoleViewer, "CAM-01")
	writeRecording(t, h.g, "CAM-02", 2)
	call := func(dev *proto.Identity, method, params string) rpcResp {
		var r rpcResp
		b := h.g.HandleRPC(dev.ID, []byte(`{"id":7,"method":"`+method+`","params":`+params+`}`))
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatal(err)
		}
		if r.ID != 7 {
			t.Fatal("rpc id not echoed")
		}
		return r
	}
	for _, m := range []string{"security.log", "devices.list", "sessions.list", "stats.system"} {
		if r := call(viewer, m, "{}"); r.Error != "forbidden" {
			t.Errorf("viewer %s: %+v", m, r)
		}
		if r := call(admin, m, "{}"); r.Error != "" {
			t.Errorf("admin %s: %s", m, r.Error)
		}
	}
	if r := call(viewer, "devices.revoke", `{"id":"`+admin.ID+`"}`); r.Error != "forbidden" {
		t.Fatal("viewer revoked admin")
	}
	for _, m := range []string{"pairing.create", "devices.set_cameras", "devices.unsuspend"} {
		if r := call(admin, m, `{"id":"`+viewer.ID+`","cameras":["*"],"role":"admin"}`); r.Error == "" {
			t.Errorf("granting operation %s exposed over remote RPC (F-01)", m)
		}
	}
	if got, _ := h.g.ACL.Get(viewer.ID); len(got.Cameras) != 1 || got.Role != RoleViewer {
		t.Fatal("viewer privileges changed")
	}
	if r := call(viewer, "recordings.list", `{"camera":"CAM-02"}`); r.Error != "forbidden" {
		t.Fatal("viewer listed recordings of a camera outside the allowlist")
	}
	if r := call(viewer, "events.list", `{"camera":"CAM-02"}`); r.Error != "forbidden" {
		t.Fatal("viewer listed events of a camera outside the allowlist")
	}
	r := call(viewer, "cameras.list", "{}")
	b, _ := json.Marshal(r.Result)
	if strings.Contains(string(b), "CAM-02") || !strings.Contains(string(b), "CAM-01") || strings.Contains(string(b), "127.0.0.1") {
		t.Fatalf("cameras.list leaks: %s", b)
	}
	if r := call(viewer, "nope", "{}"); r.Error == "" {
		t.Fatal("unknown method")
	}
	if r := call(viewer, "gateway.info", `"notanobject"`); r.Error == "" {
		t.Fatal("bad params accepted")
	}
	// revoke via RPC returns a gateway-signed receipt
	r = call(admin, "devices.revoke", `{"id":"`+viewer.ID+`"}`)
	if r.Error != "" {
		t.Fatal(r.Error)
	}
	rb, _ := json.Marshal(r.Result)
	var res struct {
		Receipt proto.Envelope `json:"receipt"`
	}
	_ = json.Unmarshal(rb, &res)
	raw, err := proto.Open(&h.g.ID.Key.PublicKey, &res.Receipt)
	if err != nil || !strings.Contains(string(raw), viewer.ID) || !strings.Contains(string(raw), `"revoke.receipt"`) {
		t.Fatalf("receipt: %v %s", err, raw)
	}
}

// ---------- pairing over the wire format ----------

func TestHandlePair(t *testing.T) {
	h := newHarness(t)
	mk := func(dev *proto.Identity, signer *proto.Identity, sec []byte, mut func(*proto.PairRequest)) *proto.Envelope {
		n := proto.NewNonce()
		req := proto.PairRequest{Header: proto.Header{Type: proto.TypePairRequest, Gateway: h.g.ID.ID, Device: dev.ID, TS: proto.Now(), Nonce: n},
			DeviceSPKI: proto.B64(dev.SPKI), DeviceName: "phone", Proof: proto.B64(proto.PairProof(sec, h.g.ID.ID, dev.ID, dev.SPKI, n))}
		if mut != nil {
			mut(&req)
		}
		env, _ := proto.Seal(signer.Key, req)
		return env
	}
	sec, _ := h.g.ACL.NewPairing(RoleViewer, []string{"CAM-01"}, 0)
	d := devIdentity(t)
	evil := devIdentity(t)
	bad := []struct {
		name string
		env  *proto.Envelope
	}{
		{"not signed by the device key", mk(d, evil, sec, nil)},
		{"other gateway", mk(d, d, sec, func(r *proto.PairRequest) { r.Gateway = "gw_" + strings.Repeat("c", 32) })},
		{"stale", mk(d, d, sec, func(r *proto.PairRequest) { r.TS -= 300_000 })},
		{"wrong type", mk(d, d, sec, func(r *proto.PairRequest) { r.Type = proto.TypeSessionOffer })},
	}
	for _, b := range bad {
		if _, err := h.g.HandlePair(b.env); err == nil {
			t.Errorf("%s: accepted", b.name)
		}
	}
	env := mk(d, d, sec, nil)
	res, err := h.g.HandlePair(env)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Open(&h.g.ID.Key.PublicKey, res)
	if err != nil {
		t.Fatal(err)
	}
	var pr proto.PairResult
	_ = json.Unmarshal(raw, &pr)
	gspki, _ := proto.UnB64(pr.GatewaySPKI)
	if pr.Role != RoleViewer || proto.VerifyIDMatchesSPKI(proto.PrefixGateway, h.g.ID.ID, gspki) != nil {
		t.Fatalf("pair result %+v", pr)
	}
	if _, err := h.g.HandlePair(env); err == nil {
		t.Fatal("replayed pair request accepted")
	}
}

// ---------- end to end through a (possibly malicious) relay ----------

type fakeCloud struct {
	h *harness
	// hooks emulate a compromised cloud
	mutateOffer   func(*proto.Envelope) *proto.Envelope
	replaceAnswer func(*proto.Envelope) *proto.Envelope
}

func (f *fakeCloud) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/ice", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ice_servers":[]}`))
	})
	mux.HandleFunc("POST /api/gateways/{id}/signal", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Env *proto.Envelope `json:"env"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		if f.mutateOffer != nil {
			b.Env = f.mutateOffer(b.Env)
		}
		ans, err := f.h.rtc.HandleOffer(r.Context(), b.Env, nil)
		if err != nil {
			w.WriteHeader(403)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		if f.replaceAnswer != nil {
			ans = f.replaceAnswer(ans)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"env": ans})
	})
	mux.HandleFunc("POST /api/gateways/{id}/close", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Env *proto.Envelope `json:"env"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		if err := f.h.rtc.HandleClose(b.Env); err != nil {
			w.WriteHeader(403)
		}
		_, _ = w.Write([]byte(`{}`))
	})
	return mux
}

func (h *harness) client(t *testing.T, role string, cams ...string) (*client.Client, *fakeCloud) {
	t.Helper()
	dev := h.device(role, cams...)
	fc := &fakeCloud{h: h}
	srv := httptest.NewServer(fc.handler())
	t.Cleanup(srv.Close)
	c := client.New(srv.URL, dev)
	c.Pins[h.g.ID.ID] = client.Pin{GatewayID: h.g.ID.ID, SPKI: proto.B64(h.g.ID.SPKI), Role: role}
	return c, fc
}

func TestE2EControlAndPlayback(t *testing.T) {
	h := newHarness(t)
	c, _ := h.client(t, RoleViewer, "CAM-01")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	s, err := c.Open(ctx, client.SessionOpts{Gateway: h.g.ID.ID, Mode: proto.ModeControl})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WaitConnected(ctx); err != nil {
		t.Fatalf("control connect: %v", err)
	}
	var info struct {
		GatewayID string `json:"gateway_id"`
		Me        struct {
			Role string `json:"role"`
		} `json:"me"`
	}
	if err := s.RPC(ctx, "gateway.info", nil, &info); err != nil || info.GatewayID != h.g.ID.ID || info.Me.Role != RoleViewer {
		t.Fatalf("rpc: %+v %v", info, err)
	}
	if err := s.RPC(ctx, "devices.list", nil, nil); err == nil {
		t.Fatal("viewer devices.list over data channel")
	}
	s.Close(ctx)
	deadline := time.Now().Add(3 * time.Second)
	for len(h.rtc.Sessions()) != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if len(h.rtc.Sessions()) != 0 {
		t.Fatal("signed close did not end the gateway session")
	}

	const frames = 25
	rec := writeRecording(t, h.g, "CAM-01", frames)
	p, err := c.Open(ctx, client.SessionOpts{Gateway: h.g.ID.ID, Camera: "CAM-01", Mode: proto.ModePlayback, Rec: rec})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close(context.Background())
	if err := p.WaitConnected(ctx); err != nil {
		t.Fatalf("playback connect: %v", err)
	}
	deadline = time.Now().Add(10 * time.Second)
	for p.Stats.Snapshot().Frames < frames && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	snap := p.Stats.Snapshot()
	if snap.Frames < frames-1 || snap.Keyframes < 2 {
		t.Fatalf("playback delivered %d/%d frames (%d key)", snap.Frames, frames, snap.Keyframes)
	}
	t.Logf("playback: %d frames, %d keyframes, %d RTP packets, %d lost", snap.Frames, snap.Keyframes, snap.RTPPackets, snap.RTPLost)

	// a recording of another camera cannot be played through an allowed camera's session
	other := writeRecording(t, h.g, "CAM-02", 5)
	x, err := c.Open(ctx, client.SessionOpts{Gateway: h.g.ID.ID, Camera: "CAM-01", Mode: proto.ModePlayback, Rec: other})
	if err == nil {
		defer x.Close(context.Background())
		time.Sleep(1500 * time.Millisecond)
		if f := x.Stats.Snapshot().Frames; f != 0 {
			t.Fatalf("cross-camera playback delivered %d frames", f)
		}
	}
}

func TestE2EMaliciousRelay(t *testing.T) {
	h := newHarness(t)
	c, fc := h.client(t, RoleViewer, "CAM-01")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	attacker, _ := proto.NewIdentity(proto.PrefixGateway)

	var lastAnswer *proto.Envelope
	cases := []struct {
		name  string
		setup func()
		tamp  func(*proto.Envelope)
		cam   string
		want  string
	}{
		{"cloud forges answer with its own key", func() {
			fc.replaceAnswer = func(a *proto.Envelope) *proto.Envelope {
				raw, _ := proto.UnB64(a.Payload)
				var ans proto.SessionAnswer
				_ = json.Unmarshal(raw, &ans)
				ans.SDP = strings.Replace(ans.SDP, "a=fingerprint:sha-256 ", "a=fingerprint:sha-256 00:", 1)
				e, _ := proto.Seal(attacker.Key, ans)
				return e
			}
		}, nil, "CAM-01", "answer rejected"},
		{"cloud edits answer SDP (fingerprint swap)", func() {
			fc.replaceAnswer = func(a *proto.Envelope) *proto.Envelope {
				raw, _ := proto.UnB64(a.Payload)
				mod := strings.Replace(string(raw), "a=fingerprint:sha-256 ", "a=fingerprint:sha-256 AA:", 1)
				return &proto.Envelope{Payload: proto.B64([]byte(mod)), Sig: a.Sig}
			}
		}, nil, "CAM-01", "answer rejected"},
		{"cloud replays an earlier genuine answer", func() {
			fc.replaceAnswer = func(a *proto.Envelope) *proto.Envelope {
				if lastAnswer == nil {
					lastAnswer = a
				}
				return lastAnswer
			}
			// prime: one genuine session to capture an answer
			if s, err := c.Open(ctx, client.SessionOpts{Gateway: h.g.ID.ID, Mode: proto.ModeControl}); err == nil {
				s.Close(ctx)
			} else {
				t.Fatalf("prime: %v", err)
			}
		}, nil, "CAM-01", "answer not bound"},
		{"client-side tamper hook", func() { fc.replaceAnswer = nil }, func(e *proto.Envelope) {
			e.Sig = proto.B64(make([]byte, 64))
		}, "CAM-01", "answer rejected"},
		{"cloud rewrites offer camera", func() {
			fc.replaceAnswer = nil
			fc.mutateOffer = func(e *proto.Envelope) *proto.Envelope {
				raw, _ := proto.UnB64(e.Payload)
				return &proto.Envelope{Payload: proto.B64([]byte(strings.Replace(string(raw), `"cam":"CAM-01"`, `"cam":"CAM-02"`, 1))), Sig: e.Sig}
			}
		}, nil, "CAM-01", "HTTP 403"},
	}
	for _, cs := range cases {
		t.Run(cs.name, func(t *testing.T) {
			cs.setup()
			mode := proto.ModeControl
			if cs.name == "cloud rewrites offer camera" {
				mode = proto.ModeLive
			}
			s, err := c.Open(ctx, client.SessionOpts{Gateway: h.g.ID.ID, Camera: cs.cam, Stream: "sub", Mode: mode, Tamper: cs.tamp})
			if err == nil {
				s.Close(ctx)
				t.Fatal("client accepted a session through a tampering relay")
			}
			if !strings.Contains(err.Error(), cs.want) {
				t.Fatalf("rejected for the wrong reason: %v (want %q)", err, cs.want)
			}
		})
	}
	fc.mutateOffer, fc.replaceAnswer = nil, nil
	// sanity: the honest path still works afterwards
	s, err := c.Open(ctx, client.SessionOpts{Gateway: h.g.ID.ID, Mode: proto.ModeControl})
	if err != nil {
		t.Fatal(err)
	}
	s.Close(ctx)

	// unpinned / wrongly pinned gateway
	c.Pins[h.g.ID.ID] = client.Pin{GatewayID: h.g.ID.ID, SPKI: proto.B64(attacker.SPKI)}
	if _, err := c.Open(ctx, client.SessionOpts{Gateway: h.g.ID.ID, Mode: proto.ModeControl}); err == nil {
		t.Fatal("pin whose SPKI does not match the gateway id accepted")
	}
	delete(c.Pins, h.g.ID.ID)
	if _, err := c.Open(ctx, client.SessionOpts{Gateway: h.g.ID.ID, Mode: proto.ModeControl}); err == nil {
		t.Fatal("unpaired gateway accepted")
	}
}

// Review 02 N-01: cloud-provided ICE URLs must not point into private/loopback space.
func TestICEURLIsPublic(t *testing.T) {
	for u, want := range map[string]bool{
		"stun:192.168.1.201:3478":               false,
		"turn:10.0.0.1:3478?transport=udp":      false,
		"turn:127.0.0.1:3478":                   false,
		"stun:[::1]:3478":                       false,
		"stun:[fe80::1]:3478":                   false,
		"turn:169.254.1.1:3478":                 false,
		"turn:100.64.1.2:3478":                  false,
		"turn:0.0.0.0:3478":                     false,
		"stun:localhost:3478":                   false,
		"stun:203.0.113.7:3478":                 true,
		"turns:198.51.100.9:5349?transport=tcp": true,
		"stun:[2001:db8::1]:3478":               true,
	} {
		if got := iceURLIsPublic(u); got != want {
			t.Errorf("iceURLIsPublic(%q)=%v want %v", u, got, want)
		}
	}
}

// Review 02 N-10: right after a restart the nonce cache is empty; offers signed before the
// process started must not be accepted (one-shot replay of a captured pre-restart offer).
func TestOfferPredatingRestartRejected(t *testing.T) {
	h := newHarness(t)
	viewer := h.device(RoleViewer, "CAM-01")
	h.g.Started = time.Now()
	env := h.offer(viewer, proto.ModeLive, "CAM-01", "sub", func(o *proto.SessionOffer) { o.TS -= 5_000 })
	if _, err := h.rtc.HandleOffer(context.Background(), env, nil); !errors.Is(err, ErrReplay) {
		t.Fatalf("pre-restart offer: got %v, want ErrReplay", err)
	}
}

// Review 03 R3-05: limit reservations must be atomic under concurrent offers.
func TestCheckLimitsConcurrentReservations(t *testing.T) {
	h := newHarness(t)
	off := &proto.SessionOffer{Mode: proto.ModeLive, Stream: "main"}
	var mu sync.Mutex
	var releases []func()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if rel, err := h.rtc.checkLimits("dev_concurrent", off); err == nil {
				mu.Lock()
				releases = append(releases, rel)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if got, want := len(releases), h.g.Cfg.MainPerDevice(); got != want {
		t.Fatalf("concurrent main reservations: got %d, want exactly %d", got, want)
	}
	for _, rel := range releases {
		rel()
	}
	rel, err := h.rtc.checkLimits("dev_concurrent", off)
	if err != nil {
		t.Fatalf("slot not released: %v", err)
	}
	rel()
}

func TestPinICEURLLiterals(t *testing.T) {
	for in, want := range map[string]string{
		"stun:203.0.113.7:3478":                 "stun:203.0.113.7:3478",
		"turns:198.51.100.9:5349?transport=tcp": "turns:198.51.100.9:5349?transport=tcp",
		"turn:203.0.113.7:3478?transport=udp":   "turn:203.0.113.7:3478?transport=udp",
	} {
		if got, ok := pinICEURL(in); !ok || got != want {
			t.Errorf("pinICEURL(%q) = %q,%v", in, got, ok)
		}
	}
	if _, ok := pinICEURL("turn:10.0.0.1:3478"); ok {
		t.Error("private literal accepted")
	}
}
