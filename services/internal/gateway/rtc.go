package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/interceptor"
	"github.com/pion/sdp/v3"
	"github.com/pion/webrtc/v4"
	pmedia "github.com/pion/webrtc/v4/pkg/media"

	"eclipse.local/cctv/internal/media"
	"eclipse.local/cctv/internal/proto"
	"eclipse.local/cctv/internal/recording"
	"eclipse.local/cctv/internal/redact"
)

// RTC owns the Pion API and all peer connections.
type RTC struct {
	pending  map[*pendingSlot]struct{} // limit reservations for sessions being set up (guarded by mu)
	g        *Gateway
	api      *webrtc.API
	udp      net.PacketConn
	mu       sync.Mutex
	sessions map[string]*Session
	seq      atomic.Uint64
	ice      atomic.Pointer[[]proto.ICEServer] // last ICE servers received from the cloud
}

// Session is one end-to-end peer connection.
type Session struct {
	ID            string    `json:"id"`
	Device        string    `json:"device"`
	Camera        string    `json:"camera,omitempty"`
	Stream        string    `json:"stream,omitempty"`
	Mode          string    `json:"mode"`
	Created       time.Time `json:"created"`
	State         string    `json:"state"`
	Frames        uint64    `json:"frames_sent"`
	Bytes         uint64    `json:"bytes_sent"`
	FirstMs       int64     `json:"first_frame_ms"` // answer → first frame written
	pc            *webrtc.PeerConnection
	sub           *media.Subscriber
	cancel        context.CancelFunc
	once          sync.Once
	answered      time.Time
	connected     chan struct{}
	rpcBusy       atomic.Int32 // >0 while this session is answering an RPC (self-revocation receipt)
	connectedOnce sync.Once
}

// NewRTC builds the Pion API: H.264 only, single UDP port (ICE mux) when configured.
func NewRTC(g *Gateway) (*RTC, error) {
	r := &RTC{g: g, sessions: map[string]*Session{}}
	se := webrtc.SettingEngine{}
	se.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	se.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
	if g.Cfg.ICEUDPPort > 0 {
		var bind net.IP
		if g.Cfg.ICEBindIP != "" {
			bind = net.ParseIP(g.Cfg.ICEBindIP)
			if bind != nil && bind.IsLoopback() {
				se.SetIncludeLoopbackCandidate(true)
			}
		}
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: bind, Port: g.Cfg.ICEUDPPort})
		if err != nil {
			return nil, fmt.Errorf("ice udp: %w", err)
		}
		r.udp = udp
		se.SetICEUDPMux(webrtc.NewICEUDPMux(nil, udp))
	}
	if len(g.Cfg.ICEPublicIPs) > 0 {
		se.SetNAT1To1IPs(g.Cfg.ICEPublicIPs, webrtc.ICECandidateTypeHost)
	}
	se.SetICETimeouts(5*time.Second, 15*time.Second, 2*time.Second)
	m := &webrtc.MediaEngine{}
	fb := []webrtc.RTCPFeedback{{Type: "goog-remb"}, {Type: "ccm", Parameter: "fir"}, {Type: "nack"}, {Type: "nack", Parameter: "pli"}}
	for i, fmtp := range []string{
		"level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f",
		"level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=640032",
		"level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=4d001f",
		"level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42001f",
	} {
		if err := m.RegisterCodec(webrtc.RTPCodecParameters{
			RTPCodecCapability: webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeH264, ClockRate: 90000, SDPFmtpLine: fmtp, RTCPFeedback: fb},
			PayloadType:        webrtc.PayloadType(102 + 2*i),
		}, webrtc.RTPCodecTypeVideo); err != nil {
			return nil, err
		}
	}
	ir := &interceptor.Registry{}
	if err := webrtc.RegisterDefaultInterceptors(m, ir); err != nil {
		return nil, err
	}
	r.api = webrtc.NewAPI(webrtc.WithSettingEngine(se), webrtc.WithMediaEngine(m), webrtc.WithInterceptorRegistry(ir))
	return r, nil
}

// SetICEServers stores ICE servers provided by the cloud (TURN credentials are short-lived).
func (r *RTC) SetICEServers(s []proto.ICEServer) {
	if len(s) > 0 {
		cp := append([]proto.ICEServer(nil), s...)
		r.ice.Store(&cp)
	}
}

func (r *RTC) iceServers(fromReq []proto.ICEServer) []webrtc.ICEServer {
	src := fromReq
	if len(src) == 0 {
		if p := r.ice.Load(); p != nil {
			src = *p
		}
	}
	cfg := r.g.Cfg
	out := make([]webrtc.ICEServer, 0, len(src)+1)
	for _, s := range src {
		urls := s.URLs
		if s.Username == "" { // STUN entry
			if len(cfg.STUNURLs) > 0 || len(cfg.TURNURLs) > 0 {
				// The gateway's network view differs from the browser's (lab/NAT setups):
				// unreachable STUN servers only stall ICE gathering.
				continue
			}
		} else if len(cfg.TURNURLs) > 0 {
			urls = cfg.TURNURLs // locally configured: trusted
		}
		if len(cfg.TURNURLs) == 0 || s.Username == "" {
			urls = r.safeCloudICEURLs(urls)
		}
		if len(urls) == 0 {
			continue
		}
		out = append(out, webrtc.ICEServer{URLs: urls, Username: s.Username, Credential: s.Credential})
	}
	if len(cfg.STUNURLs) > 0 {
		out = append(out, webrtc.ICEServer{URLs: cfg.STUNURLs})
	}
	return out
}

// Errors surfaced to clients (kept generic on purpose).
var (
	ErrUnauthorized = errors.New("unauthorized")
	ErrReplay       = errors.New("replayed or stale request")
	ErrBusy         = errors.New("gateway session limit reached")
)

// HandleOffer verifies a signed session offer and returns a signed answer.
func (r *RTC) HandleOffer(ctx context.Context, env *proto.Envelope, ice []proto.ICEServer) (*proto.Envelope, error) {
	g := r.g
	hdr, err := proto.PeekHeader(env)
	if err != nil {
		return nil, ErrUnauthorized
	}
	pub, dev, err := g.ACL.PublicKey(hdr.Device)
	if err != nil {
		g.Log.Warn("offer rejected", "device", hdr.Device, "reason", err.Error())
		g.Events.Security("session_rejected", hdr.Device, err.Error())
		return nil, ErrUnauthorized
	}
	raw, err := proto.Open(pub, env)
	if err != nil {
		g.Events.Security("session_bad_signature", hdr.Device, "")
		return nil, ErrUnauthorized
	}
	var off proto.SessionOffer
	if err := json.Unmarshal(raw, &off); err != nil {
		return nil, ErrUnauthorized
	}
	if off.Type != proto.TypeSessionOffer || off.Gateway != g.ID.ID || off.Device != dev.ID {
		return nil, ErrUnauthorized
	}
	if err := off.CheckFresh(time.Now()); err != nil {
		g.Events.Security("session_stale", dev.ID, err.Error())
		return nil, ErrReplay
	}
	if time.Since(g.Started) < proto.MaxClockSkew && off.TS < g.Started.UnixMilli() {
		// The in-memory nonce cache is empty after a restart, so an offer signed before this
		// process started (still inside the ±skew window) could be replayed once. During the first
		// skew window such offers are refused; a client whose clock lags retries after that window.
		g.Events.Security("session_stale", dev.ID, "offer predates gateway start")
		return nil, ErrReplay
	}
	if !g.nonces.Use(dev.ID + "|" + off.Nonce) {
		g.Events.Security("session_replay", dev.ID, "")
		return nil, ErrReplay
	}
	switch off.Mode {
	case proto.ModeLive, proto.ModePlayback:
		if c, ok := g.Cfg.Camera(off.Camera); !ok || !c.Enabled {
			g.Events.Security("session_unknown_camera", dev.ID, "")
			return nil, errors.New("unknown camera")
		}
		if !dev.MayView(off.Camera) {
			g.Events.Security("camera_denied", dev.ID, off.Camera)
			return nil, ErrUnauthorized
		}
	case proto.ModeControl:
	default:
		return nil, errors.New("invalid mode")
	}
	if err := checkOfferSDP(off.Mode, off.SDP); err != nil {
		g.Events.Security("session_bad_sdp", dev.ID, err.Error())
		return nil, err
	}
	release, err := r.checkLimits(dev.ID, &off)
	if err != nil {
		return nil, err
	}
	defer release() // the session (if any) is registered in r.sessions before this runs
	g.ACL.Touch(dev.ID)
	sess, sdp, err := r.newSession(ctx, dev, &off, ice)
	if err != nil {
		g.Log.Warn("session setup failed", "device", dev.ID, "err", redact.Error(err))
		return nil, err
	}
	ans := proto.SessionAnswer{
		Header:    proto.Header{Type: proto.TypeSessionAnswer, Gateway: g.ID.ID, Device: dev.ID, TS: proto.Now(), Nonce: proto.NewNonce()},
		SessionID: sess.ID, ReqNonce: off.Nonce, SDP: sdp,
	}
	return proto.Seal(g.ID.Key, ans)
}

// HandleClose processes a signed session.close.
func (r *RTC) HandleClose(env *proto.Envelope) error {
	hdr, err := proto.PeekHeader(env)
	if err != nil {
		return ErrUnauthorized
	}
	pub, _, err := r.g.ACL.PublicKey(hdr.Device)
	if err != nil {
		return ErrUnauthorized
	}
	raw, err := proto.Open(pub, env)
	if err != nil {
		return ErrUnauthorized
	}
	var c proto.SessionClose
	if err := json.Unmarshal(raw, &c); err != nil || c.Type != proto.TypeSessionClose || c.Gateway != r.g.ID.ID {
		return ErrUnauthorized
	}
	if err := c.CheckFresh(time.Now()); err != nil || !r.g.nonces.Use(c.Device+"|"+c.Nonce) {
		return ErrReplay
	}
	r.mu.Lock()
	s, ok := r.sessions[c.SessionID]
	r.mu.Unlock()
	if !ok || s.Device != c.Device {
		return nil
	}
	r.closeSession(s, "closed by device")
	return nil
}

func (r *RTC) newSession(parent context.Context, dev *Device, off *proto.SessionOffer, ice []proto.ICEServer) (*Session, string, error) {
	g := r.g
	pc, err := r.api.NewPeerConnection(webrtc.Configuration{ICEServers: r.iceServers(ice), BundlePolicy: webrtc.BundlePolicyMaxBundle})
	if err != nil {
		return nil, "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), g.Cfg.SessionMax())
	s := &Session{
		ID: fmt.Sprintf("s%d-%s", r.seq.Add(1), proto.NewNonce()[:8]), Device: dev.ID, Camera: off.Camera, Stream: off.Stream,
		Mode: off.Mode, Created: time.Now(), State: "new", pc: pc, cancel: cancel, connected: make(chan struct{}),
	}
	fail := func(err error) (*Session, string, error) {
		cancel()
		_ = pc.Close()
		return nil, "", err
	}
	var track *webrtc.TrackLocalStaticSample
	if off.Mode == proto.ModeLive || off.Mode == proto.ModePlayback {
		track, err = webrtc.NewTrackLocalStaticSample(webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeH264, ClockRate: 90000}, "video", "eclipse-"+off.Camera)
		if err != nil {
			return fail(err)
		}
		snd, err := pc.AddTrack(track)
		if err != nil {
			return fail(err)
		}
		go func() { // drain RTCP (PLI/NACK handled by interceptors)
			buf := make([]byte, 1500)
			for {
				if _, _, err := snd.Read(buf); err != nil {
					return
				}
			}
		}()
	}
	if off.Mode == proto.ModeControl {
		pc.OnDataChannel(func(dc *webrtc.DataChannel) {
			if dc.Label() != "rpc" {
				_ = dc.Close()
				return
			}
			dc.OnMessage(func(msg webrtc.DataChannelMessage) {
				s.rpcBusy.Add(1)
				resp := r.g.HandleRPC(dev.ID, msg.Data)
				_ = dc.Send(resp)
				s.rpcBusy.Add(-1)
				// If this RPC revoked/suspended the caller itself, CloseDevice skipped this session so
				// the signed receipt could be delivered; close it now (after a short flush).
				if d, ok := r.g.ACL.Get(dev.ID); !ok || !d.Active() {
					go func() {
						for i := 0; i < 20 && dc.BufferedAmount() > 0; i++ {
							time.Sleep(50 * time.Millisecond)
						}
						time.Sleep(100 * time.Millisecond)
						r.closeSession(s, "device access changed")
					}()
				}
			})
		})
	}
	pc.OnConnectionStateChange(func(st webrtc.PeerConnectionState) {
		r.mu.Lock()
		s.State = st.String()
		r.mu.Unlock()
		switch st {
		case webrtc.PeerConnectionStateConnected:
			s.connectedOnce.Do(func() { close(s.connected) })
		case webrtc.PeerConnectionStateFailed, webrtc.PeerConnectionStateClosed:
			r.closeSession(s, "peer "+st.String())
		}
	})
	if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: off.SDP}); err != nil {
		return fail(fmt.Errorf("bad offer: %w", err))
	}
	ans, err := pc.CreateAnswer(nil)
	if err != nil {
		return fail(err)
	}
	gather := webrtc.GatheringCompletePromise(pc)
	if err := pc.SetLocalDescription(ans); err != nil {
		return fail(err)
	}
	select {
	case <-gather:
	case <-time.After(8 * time.Second):
		g.Log.Warn("ICE gathering timeout; answering with partial candidates")
	case <-parent.Done():
		return fail(parent.Err())
	}
	s.answered = time.Now()
	r.mu.Lock()
	r.sessions[s.ID] = s
	r.mu.Unlock()
	g.Events.Security("session_opened", dev.ID, off.Mode+" "+off.Camera+" "+off.Stream)

	switch off.Mode {
	case proto.ModeLive:
		src, err := g.Source(off.Camera, off.Stream)
		if err != nil {
			r.closeSession(s, err.Error())
			return nil, "", err
		}
		s.sub = src.Subscribe("webrtc:"+s.ID, false)
		go r.pumpLive(ctx, s, track)
	case proto.ModePlayback:
		go r.pumpPlayback(ctx, s, track, off.Rec)
	default:
		go func() { <-ctx.Done(); r.closeSession(s, "session lifetime reached") }()
	}
	return s, pc.LocalDescription().SDP, nil
}

func (r *RTC) pumpLive(ctx context.Context, s *Session, track *webrtc.TrackLocalStaticSample) {
	defer r.closeSession(s, "stream ended")
	var last time.Duration
	first := true
	for {
		select {
		case <-ctx.Done():
			return
		case au, ok := <-s.sub.C:
			if !ok {
				return
			}
			dur := time.Second / 25
			if !first && au.PTS > last && au.PTS-last < time.Second {
				dur = au.PTS - last
			}
			if au.Cached {
				dur = time.Millisecond // fast-forward through the cached GOP
			}
			last = au.PTS
			data := media.AnnexB(au.NALUs)
			if latencySEI {
				data = append(seiTimestamp(au.Recv), data...)
			}
			if err := track.WriteSample(pmedia.Sample{Data: data, Duration: dur}); err != nil && !errors.Is(err, io.ErrClosedPipe) {
				return
			}
			if first {
				first = false
				r.mu.Lock()
				s.FirstMs = time.Since(s.answered).Milliseconds()
				r.mu.Unlock()
			}
			atomic.AddUint64(&s.Frames, 1)
			atomic.AddUint64(&s.Bytes, uint64(len(data)))
		}
	}
}

func (r *RTC) pumpPlayback(ctx context.Context, s *Session, track *webrtc.TrackLocalStaticSample, recID string) {
	defer r.closeSession(s, "playback ended")
	parts := strings.SplitN(recID, "/", 2)
	if len(parts) != 2 || parts[0] != s.Camera {
		r.g.Log.Warn("playback rejected: recording/camera mismatch", "rec", recID, "camera", s.Camera)
		return
	}
	path, err := recording.Resolve(r.g.Cfg.RecordingsDir, recID)
	if err != nil {
		r.g.Log.Warn("playback rejected", "rec", recID, "err", err.Error())
		return
	}
	// Recordings have no GOP cache: frames written before DTLS is up would be lost,
	// so wait for the peer connection first.
	select {
	case <-s.connected:
	case <-ctx.Done():
		return
	case <-time.After(20 * time.Second):
		r.g.Log.Warn("playback peer never connected", "sid", s.ID)
		return
	}
	rd, err := recording.Open(path, r.g.RecKeys.Identity)
	if err != nil {
		r.g.Log.Warn("playback open failed", "rec", recID, "err", err.Error())
		return
	}
	defer rd.Close()
	if ms, _ := strconv.ParseInt(parts[1], 10, 64); rd.Camera != parts[0] || rd.Start.UnixMilli() != ms {
		// The authenticated header inside the ciphertext must match the requested id: a file renamed
		// or copied into another camera's folder must not be served as that camera's footage.
		r.g.Log.Warn("playback rejected: segment header mismatch", "rec", recID)
		r.g.Events.Security("recording_header_mismatch", s.Device, recID)
		return
	}
	r.g.Events.Security("recording_played", s.Device, recID)
	start := time.Now()
	var last time.Duration
	first := true
	for {
		f, err := rd.Next()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				r.g.Log.Warn("playback read failed", "rec", recID, "err", err.Error())
			}
			return
		}
		if wait := time.Until(start.Add(f.PTS)); wait > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
		dur := time.Second / 25
		if !first && f.PTS > last && f.PTS-last < time.Second {
			dur = f.PTS - last
		}
		last = f.PTS
		if first {
			first = false
			r.mu.Lock()
			s.FirstMs = time.Since(s.answered).Milliseconds()
			r.mu.Unlock()
		}
		if err := track.WriteSample(pmedia.Sample{Data: f.AnnexB, Duration: dur}); err != nil && !errors.Is(err, io.ErrClosedPipe) {
			return
		}
		atomic.AddUint64(&s.Frames, 1)
		atomic.AddUint64(&s.Bytes, uint64(len(f.AnnexB)))
	}
}

func (r *RTC) closeSession(s *Session, reason string) {
	s.once.Do(func() {
		r.mu.Lock()
		delete(r.sessions, s.ID)
		r.mu.Unlock()
		s.cancel()
		if s.sub != nil {
			s.sub.Close()
		}
		_ = s.pc.Close()
		r.g.Log.Info("session closed", "sid", s.ID, "device", s.Device, "reason", reason)
	})
}

// CloseDevice closes every session of a device (revocation / ACL change).
func (r *RTC) CloseDevice(id, reason string) int {
	r.mu.Lock()
	var list []*Session
	for _, s := range r.sessions {
		if s.Device == id && s.rpcBusy.Load() == 0 { // a busy RPC session closes itself after replying
			list = append(list, s)
		}
	}
	r.mu.Unlock()
	for _, s := range list {
		r.closeSession(s, reason)
	}
	return len(list)
}

// CloseAll closes every session.
func (r *RTC) CloseAll(reason string) {
	r.mu.Lock()
	list := make([]*Session, 0, len(r.sessions))
	for _, s := range r.sessions {
		list = append(list, s)
	}
	r.mu.Unlock()
	for _, s := range list {
		r.closeSession(s, reason)
	}
	if r.udp != nil {
		_ = r.udp.Close()
	}
}

// Sessions returns a snapshot of active sessions.
func (r *RTC) Sessions() []Session {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Session, 0, len(r.sessions))
	for _, s := range r.sessions {
		out = append(out, Session{ID: s.ID, Device: s.Device, Camera: s.Camera, Stream: s.Stream, Mode: s.Mode, Created: s.Created,
			State: s.State, Frames: atomic.LoadUint64(&s.Frames), Bytes: atomic.LoadUint64(&s.Bytes), FirstMs: s.FirstMs})
	}
	return out
}

// Per-device and per-kind limits (supervisor finding F-10: gateway DoS / camera exhaustion).
const (
	maxSessionsPerDevice = 32 // 25-tile grid + control session + headroom
	maxPlaybackSessions  = 4
	maxMainPerDevice     = 4
)

// pendingSlot is a limit reservation held while a session is being set up (ICE gathering can take
// seconds), so concurrent offers cannot all pass the check (review 02 N-05).
type pendingSlot struct {
	device, mode, stream string
}

func (r *RTC) checkLimits(dev string, off *proto.SessionOffer) (func(), error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.sessions)+len(r.pending) >= r.g.Cfg.MaxSessions {
		return nil, ErrBusy
	}
	perDev, playback, mainDev := 0, 0, 0
	count := func(device, mode, stream string) {
		if device == dev {
			perDev++
			if mode == proto.ModeLive && stream == "main" {
				mainDev++
			}
		}
		if mode == proto.ModePlayback {
			playback++
		}
	}
	for _, s := range r.sessions {
		count(s.Device, s.Mode, s.Stream)
	}
	for p := range r.pending {
		count(p.device, p.mode, p.stream)
	}
	switch {
	case perDev >= maxSessionsPerDevice:
		return nil, ErrBusy
	case off.Mode == proto.ModePlayback && playback >= maxPlaybackSessions:
		return nil, ErrBusy
	case off.Mode == proto.ModeLive && off.Stream == "main" && mainDev >= r.g.Cfg.MainPerDevice():
		return nil, ErrBusy
	}
	slot := &pendingSlot{device: dev, mode: off.Mode, stream: off.Stream}
	if r.pending == nil {
		r.pending = map[*pendingSlot]struct{}{}
	}
	r.pending[slot] = struct{}{}
	return func() {
		r.mu.Lock()
		delete(r.pending, slot)
		r.mu.Unlock()
	}, nil
}

// checkOfferSDP enforces that the offer's media sections match the authorised mode
// (supervisor finding F-05): live/playback = exactly one video m-line receiving only,
// control = exactly one application (data channel) m-line.
func checkOfferSDP(mode, raw string) error {
	var sd sdp.SessionDescription
	if err := sd.UnmarshalString(raw); err != nil {
		return errors.New("bad offer sdp")
	}
	video, app, other := 0, 0, 0
	for _, m := range sd.MediaDescriptions {
		switch m.MediaName.Media {
		case "video":
			video++
			recvonly := false
			for _, a := range m.Attributes {
				switch a.Key {
				case "sendrecv", "sendonly", "inactive":
					return errors.New("offer must be recvonly")
				case "recvonly":
					recvonly = true
				}
			}
			if !recvonly { // no direction attribute means sendrecv (RFC 3264)
				return errors.New("offer must be recvonly")
			}
		case "application":
			app++
		default:
			other++
		}
	}
	switch mode {
	case proto.ModeLive, proto.ModePlayback:
		if video != 1 || app != 0 || other != 0 {
			return errors.New("offer media does not match mode")
		}
	case proto.ModeControl:
		if app != 1 || video != 0 || other != 0 {
			return errors.New("offer media does not match mode")
		}
	}
	return nil
}

// latencySEI enables an H.264 SEI (user_data_unregistered) carrying the gateway receive time,
// used only by the benchmark probe to measure gateway-ingest → client latency. Browsers ignore it.
var latencySEI = os.Getenv("ECLIPSE_LATENCY_SEI") == "1"

// LatencySEIUUID identifies Eclipse latency SEI payloads.
var LatencySEIUUID = [16]byte{0xec, 0x11, 0x9e, 0x5e, 0x1a, 0x7e, 0x4c, 0x79, 0x8a, 0x55, 0x0c, 0xc7, 0x1e, 0x55, 0xa1, 0x01}

func seiTimestamp(t time.Time) []byte {
	payload := make([]byte, 0, 24)
	payload = append(payload, LatencySEIUUID[:]...)
	ns := uint64(t.UnixNano())
	for i := 7; i >= 0; i-- {
		payload = append(payload, byte(ns>>(8*i)))
	}
	// emulation prevention is not needed for the UUID chosen, but the timestamp may contain 0x0000xx;
	// apply it to be standards-compliant.
	body := []byte{0x06, 0x05, byte(len(payload))}
	zeros := 0
	for _, b := range payload {
		if zeros >= 2 && b <= 3 {
			body = append(body, 3)
			zeros = 0
		}
		body = append(body, b)
		if b == 0 {
			zeros++
		} else {
			zeros = 0
		}
	}
	body = append(body, 0x80)
	return append([]byte{0, 0, 0, 1}, body...)
}

// safeCloudICEURLs drops cloud-provided STUN/TURN URLs that point into private, loopback or
// link-local address space (review 02 N-01): a malicious cloud must not be able to make the
// gateway send traffic to hosts on the camera LAN. Locally configured stun_urls/turn_urls are
// trusted and not filtered; allow_private_ice_servers disables the check (labs only).
func (r *RTC) safeCloudICEURLs(urls []string) []string {
	if r.g.Cfg.AllowPrivateICE {
		return urls
	}
	out := urls[:0:0]
	for _, u := range urls {
		if pinned, ok := pinICEURL(u); ok {
			out = append(out, pinned)
		} else {
			r.g.Log.Warn("ignoring cloud ICE server in private address space", "url", u)
		}
	}
	return out
}

// pinICEURL checks a cloud-provided ICE URL and, for plain stun:/turn: URLs with a host name,
// replaces the name with the public address it resolved to. Pion would otherwise resolve the name
// a second time, and a malicious DNS answer could then point into the LAN (DNS rebinding, review 03
// R3-01). turns: keeps its name for TLS server authentication; a rebinding attacker there only gets
// a TLS ClientHello to a LAN host, which cannot present a valid certificate.
func pinICEURL(u string) (string, bool) {
	if !iceURLIsPublic(u) {
		return "", false
	}
	scheme, rest, _ := strings.Cut(u, ":")
	query := ""
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		rest, query = rest[:i], rest[i:]
	}
	host, port, err := net.SplitHostPort(rest)
	if err != nil {
		host, port = strings.Trim(rest, "[]"), ""
	}
	if net.ParseIP(host) != nil || strings.EqualFold(scheme, "turns") || strings.EqualFold(scheme, "stuns") {
		return u, true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return "", false
	}
	for _, a := range addrs {
		if ip4 := a.IP.To4(); ip4 != nil && isPublicIP(ip4) { // gateway ICE is UDP4-only
			hp := ip4.String()
			if port != "" {
				hp = net.JoinHostPort(hp, port)
			}
			return scheme + ":" + hp + query, true
		}
	}
	return "", false
}

func isPublicIP(ip net.IP) bool {
	return !(ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() ||
		ip.IsMulticast() || ip.IsInterfaceLocalMulticast() || cgnat.Contains(ip))
}

// iceServerPortOK limits cloud-provided ICE servers to the usual STUN/TURN ports or unprivileged
// ports, so the cloud cannot aim gateway traffic at well-known service ports.
func iceServerPortOK(port string) bool {
	if port == "" {
		return true // scheme default (3478 / 5349)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n <= 0 || n > 65535 {
		return false
	}
	return n == 443 || n == 3478 || n == 5349 || n >= 1024
}

func iceURLIsPublic(u string) bool {
	rest := u
	if i := strings.IndexByte(rest, ':'); i >= 0 { // strip scheme (stun:, stuns:, turn:, turns:)
		rest = rest[i+1:]
	}
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		rest = rest[:i]
	}
	host := rest
	if h, p, err := net.SplitHostPort(rest); err == nil {
		host = h
		if !iceServerPortOK(p) {
			return false
		}
	}
	host = strings.Trim(host, "[]")
	if host == "" || strings.EqualFold(host, "localhost") {
		return false
	}
	ips := []net.IP{net.ParseIP(host)}
	if ips[0] == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(addrs) == 0 {
			return false
		}
		ips = ips[:0]
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
	}
	for _, ip := range ips {
		if !isPublicIP(ip) {
			return false
		}
	}
	return true
}

var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}
