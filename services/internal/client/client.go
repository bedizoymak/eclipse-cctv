// Package client is a headless Eclipse device client (used by the probe tool, tests, lab and
// benchmarks). It implements the same verification rules as the web/mobile clients:
// the gateway key is pinned at pairing and every answer is verified before use.
package client

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/interceptor"
	"github.com/pion/rtp"
	"github.com/pion/rtp/codecs"
	"github.com/pion/webrtc/v4"

	"eclipse.local/cctv/internal/proto"
)

// Pin is a pinned gateway key.
type Pin struct {
	GatewayID string `json:"gateway_id"`
	SPKI      string `json:"spki"`
	Role      string `json:"role"`
}

// State is the persisted client state (device key path + pins + session token).
type State struct {
	DeviceKeyPath string         `json:"device_key_path"`
	Pins          map[string]Pin `json:"pins"`
	Token         string         `json:"token,omitempty"`
}

// Client talks to the cloud on behalf of one device.
type Client struct {
	Base   string // http(s)://cloud
	ID     *proto.Identity
	HTTP   *http.Client
	Token  string
	Pins   map[string]Pin
	Policy webrtc.ICETransportPolicy
	// AllowLoopback lets Pion gather/accept loopback candidates (single-host development only).
	AllowLoopback bool

	mu       sync.Mutex
	clockOff time.Duration
}

// New creates a client with the given identity.
func New(base string, id *proto.Identity) *Client {
	return &Client{Base: strings.TrimRight(base, "/"), ID: id, HTTP: &http.Client{Timeout: 30 * time.Second}, Pins: map[string]Pin{}}
}

// APIError is a non-2xx response.
type APIError struct {
	Code int
	Msg  string
}

func (e *APIError) Error() string { return fmt.Sprintf("HTTP %d: %s", e.Code, e.Msg) }

// Do performs a JSON request.
func (c *Client) Do(ctx context.Context, method, path string, body, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		return &APIError{Code: resp.StatusCode, Msg: e.Error}
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// maxClockOffset bounds how far the cloud may move the client clock used for signed timestamps.
const maxClockOffset = 30 * time.Second

// SyncClock estimates the offset between local and cloud clocks (used for envelope timestamps).
func (c *Client) SyncClock(ctx context.Context) {
	var r struct {
		NowMs int64 `json:"now_ms"`
	}
	t0 := time.Now()
	if c.Do(ctx, "GET", "/api/time", nil, &r) == nil {
		rtt := time.Since(t0)
		srv := time.UnixMilli(r.NowMs).Add(rtt / 2)
		c.mu.Lock()
		c.clockOff = time.Until(srv)
		// The cloud is untrusted: adopt its clock only to fix small drift. A large offset would let
		// a malicious cloud pre- or post-date our signed offers (review 02 N-10).
		if c.clockOff.Abs() < time.Second || c.clockOff.Abs() > maxClockOffset {
			c.clockOff = 0
		}
		c.mu.Unlock()
	}
}

func (c *Client) now() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Add(c.clockOff).UnixMilli()
}

// RedeemLink registers this device with a one-time link code and stores the device session token.
func (c *Client) RedeemLink(ctx context.Context, code, name, kind string) error {
	ts := c.now()
	sig, err := c.ID.Sign(proto.DeviceAuthMessage(code, c.ID.ID, ts))
	if err != nil {
		return err
	}
	var r struct {
		Token string `json:"token"`
	}
	if err := c.Do(ctx, "POST", "/api/device-links/redeem", map[string]any{"spki": proto.B64(c.ID.SPKI), "name": name, "kind": kind, "code": code, "ts": ts, "sig": proto.B64(sig)}, &r); err != nil {
		return err
	}
	c.Token = r.Token
	return nil
}

// Login obtains a fresh device session via challenge/response.
func (c *Client) Login(ctx context.Context) error {
	var ch struct {
		Nonce string `json:"nonce"`
	}
	if err := c.Do(ctx, "POST", "/api/device-auth/challenge", map[string]any{}, &ch); err != nil {
		return err
	}
	ts := c.now()
	sig, err := c.ID.Sign(proto.DeviceAuthMessage(ch.Nonce, c.ID.ID, ts))
	if err != nil {
		return err
	}
	var r struct {
		Token string `json:"token"`
	}
	if err := c.Do(ctx, "POST", "/api/device-auth/verify", map[string]any{"device_id": c.ID.ID, "nonce": ch.Nonce, "ts": ts, "sig": proto.B64(sig)}, &r); err != nil {
		return err
	}
	c.Token = r.Token
	return nil
}

// Pair redeems a gateway pairing code and pins the gateway key.
func (c *Client) Pair(ctx context.Context, code, name string) (*Pin, error) {
	pc, err := proto.ParsePairingCode(code)
	if err != nil {
		return nil, err
	}
	req := proto.PairRequest{
		Header:     proto.Header{Type: proto.TypePairRequest, Gateway: pc.GatewayID, Device: c.ID.ID, TS: c.now(), Nonce: proto.NewNonce()},
		DeviceSPKI: proto.B64(c.ID.SPKI), DeviceName: name,
	}
	req.Proof = proto.B64(proto.PairProof(pc.Secret, pc.GatewayID, c.ID.ID, c.ID.SPKI, req.Nonce))
	env, err := proto.Seal(c.ID.Key, req)
	if err != nil {
		return nil, err
	}
	var r struct {
		Env *proto.Envelope `json:"env"`
	}
	if err := c.Do(ctx, "POST", "/api/gateways/"+pc.GatewayID+"/pair", map[string]any{"env": env}, &r); err != nil {
		return nil, err
	}
	// Verify: gateway SPKI must hash to the gateway id from the code (out-of-band trust anchor).
	raw, err := proto.UnB64(r.Env.Payload)
	if err != nil {
		return nil, err
	}
	var res proto.PairResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	gspki, err := proto.UnB64(res.GatewaySPKI)
	if err != nil {
		return nil, err
	}
	if err := proto.VerifyIDMatchesSPKI(proto.PrefixGateway, pc.GatewayID, gspki); err != nil {
		return nil, errors.New("pairing: gateway key does not match pairing code (possible MITM)")
	}
	gpub, err := proto.ParseSPKI(gspki)
	if err != nil {
		return nil, err
	}
	raw2, err := proto.Open(gpub, r.Env)
	if err != nil {
		return nil, errors.New("pairing: bad gateway signature")
	}
	if !bytes.Equal(raw, raw2) {
		return nil, errors.New("pairing: payload mismatch")
	}
	if res.Type != proto.TypePairResult || res.ReqNonce != req.Nonce || res.Device != c.ID.ID || res.Gateway != pc.GatewayID {
		return nil, errors.New("pairing: result not bound to request")
	}
	p := Pin{GatewayID: pc.GatewayID, SPKI: res.GatewaySPKI, Role: res.Role}
	c.Pins[pc.GatewayID] = p
	return &p, nil
}

func (c *Client) gatewayKey(gw string) (*ecdsa.PublicKey, error) {
	p, ok := c.Pins[gw]
	if !ok {
		return nil, errors.New("gateway not paired (no pinned key)")
	}
	spki, err := proto.UnB64(p.SPKI)
	if err != nil {
		return nil, err
	}
	if err := proto.VerifyIDMatchesSPKI(proto.PrefixGateway, gw, spki); err != nil {
		return nil, err
	}
	return proto.ParseSPKI(spki)
}

// ICEServers fetches ICE servers from the cloud.
func (c *Client) ICEServers(ctx context.Context) ([]webrtc.ICEServer, error) {
	var r struct {
		ICE []proto.ICEServer `json:"ice_servers"`
	}
	if err := c.Do(ctx, "GET", "/api/ice", nil, &r); err != nil {
		return nil, err
	}
	out := make([]webrtc.ICEServer, 0, len(r.ICE))
	for _, s := range r.ICE {
		out = append(out, webrtc.ICEServer{URLs: s.URLs, Username: s.Username, Credential: s.Credential})
	}
	return out, nil
}

// SessionOpts selects what to open.
type SessionOpts struct {
	Gateway string
	Camera  string
	Stream  string // main | sub
	Mode    string // live | playback | control
	Rec     string
	// Tamper is a test hook that can modify the signed answer before verification.
	Tamper func(*proto.Envelope)
}

// Session is an open peer connection.
type Session struct {
	ID       string
	PC       *webrtc.PeerConnection
	DC       *webrtc.DataChannel
	Stats    *RecvStats
	Opened   time.Time
	Answered time.Time
	ICEPair  atomic.Value // string: selected candidate pair types, e.g. "host/host" or "relay/host"
	c        *Client
	gw       string
	rpcMu    sync.Mutex
	rpcSeq   int64
	rpcWait  map[int64]chan rpcResp
	dcOpen   chan struct{}
	closed   atomic.Bool
}

// RecvStats counts received video.
type RecvStats struct {
	mu         sync.Mutex
	Frames     uint64
	Keyframes  uint64
	Bytes      uint64
	RTPPackets uint64
	RTPLost    uint64
	FirstFrame time.Time
	LastFrame  time.Time
	LatSamples []time.Duration // gateway-ingest → client (latency SEI)
	lastSeq    uint16
	haveSeq    bool
}

// RecvSnapshot is a lock-free copy of RecvStats.
type RecvSnapshot struct {
	Frames, Keyframes, Bytes, RTPPackets, RTPLost uint64
	FirstFrame, LastFrame                         time.Time
	LatSamples                                    []time.Duration
}

// Snapshot returns a copy.
func (s *RecvStats) Snapshot() RecvSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return RecvSnapshot{Frames: s.Frames, Keyframes: s.Keyframes, Bytes: s.Bytes, RTPPackets: s.RTPPackets, RTPLost: s.RTPLost,
		FirstFrame: s.FirstFrame, LastFrame: s.LastFrame, LatSamples: append([]time.Duration(nil), s.LatSamples...)}
}

func (c *Client) api(loopback bool) (*webrtc.API, error) {
	se := webrtc.SettingEngine{}
	se.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
	if loopback {
		se.SetIncludeLoopbackCandidate(true)
	}
	m := &webrtc.MediaEngine{}
	fb := []webrtc.RTCPFeedback{{Type: "nack"}, {Type: "nack", Parameter: "pli"}}
	if err := m.RegisterCodec(webrtc.RTPCodecParameters{
		RTPCodecCapability: webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeH264, ClockRate: 90000, SDPFmtpLine: "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f", RTCPFeedback: fb},
		PayloadType:        102,
	}, webrtc.RTPCodecTypeVideo); err != nil {
		return nil, err
	}
	ir := &interceptor.Registry{}
	if err := webrtc.RegisterDefaultInterceptors(m, ir); err != nil {
		return nil, err
	}
	return webrtc.NewAPI(webrtc.WithSettingEngine(se), webrtc.WithMediaEngine(m), webrtc.WithInterceptorRegistry(ir)), nil
}

// Open establishes a verified end-to-end session.
func (c *Client) Open(ctx context.Context, o SessionOpts) (*Session, error) {
	gpub, err := c.gatewayKey(o.Gateway)
	if err != nil {
		return nil, err
	}
	ice, err := c.ICEServers(ctx)
	if err != nil {
		return nil, err
	}
	api, err := c.api(c.AllowLoopback)
	if err != nil {
		return nil, err
	}
	pc, err := api.NewPeerConnection(webrtc.Configuration{ICEServers: ice, ICETransportPolicy: c.Policy, BundlePolicy: webrtc.BundlePolicyMaxBundle})
	if err != nil {
		return nil, err
	}
	s := &Session{PC: pc, Stats: &RecvStats{}, Opened: time.Now(), c: c, gw: o.Gateway, rpcWait: map[int64]chan rpcResp{}, dcOpen: make(chan struct{})}
	s.ICEPair.Store("")
	fail := func(err error) (*Session, error) { _ = pc.Close(); return nil, err }
	if o.Mode == proto.ModeControl {
		dc, err := pc.CreateDataChannel("rpc", nil)
		if err != nil {
			return fail(err)
		}
		s.DC = dc
		dc.OnOpen(func() { close(s.dcOpen) })
		dc.OnMessage(func(m webrtc.DataChannelMessage) {
			var r rpcResp
			if json.Unmarshal(m.Data, &r) == nil {
				s.rpcMu.Lock()
				ch := s.rpcWait[r.ID]
				delete(s.rpcWait, r.ID)
				s.rpcMu.Unlock()
				if ch != nil {
					ch <- r
				}
			}
		})
	} else {
		if _, err := pc.AddTransceiverFromKind(webrtc.RTPCodecTypeVideo, webrtc.RTPTransceiverInit{Direction: webrtc.RTPTransceiverDirectionRecvonly}); err != nil {
			return fail(err)
		}
		pc.OnTrack(func(t *webrtc.TrackRemote, _ *webrtc.RTPReceiver) { go s.readTrack(t) })
	}
	pc.OnICEConnectionStateChange(func(st webrtc.ICEConnectionState) {
		if st == webrtc.ICEConnectionStateConnected {
			if p, err := pc.SCTP().Transport().ICETransport().GetSelectedCandidatePair(); err == nil && p != nil {
				s.ICEPair.Store(p.Local.Typ.String() + "/" + p.Remote.Typ.String())
			}
		}
	})
	offer, err := pc.CreateOffer(nil)
	if err != nil {
		return fail(err)
	}
	gather := webrtc.GatheringCompletePromise(pc)
	if err := pc.SetLocalDescription(offer); err != nil {
		return fail(err)
	}
	select {
	case <-gather:
	case <-time.After(8 * time.Second):
	case <-ctx.Done():
		return fail(ctx.Err())
	}
	off := proto.SessionOffer{
		Header: proto.Header{Type: proto.TypeSessionOffer, Gateway: o.Gateway, Device: c.ID.ID, TS: c.now(), Nonce: proto.NewNonce()},
		Camera: o.Camera, Stream: o.Stream, Mode: o.Mode, Rec: o.Rec, SDP: pc.LocalDescription().SDP,
	}
	env, err := proto.Seal(c.ID.Key, off)
	if err != nil {
		return fail(err)
	}
	var r struct {
		Env *proto.Envelope `json:"env"`
	}
	if err := c.Do(ctx, "POST", "/api/gateways/"+o.Gateway+"/signal", map[string]any{"env": env}, &r); err != nil {
		return fail(err)
	}
	if o.Tamper != nil {
		o.Tamper(r.Env)
	}
	raw, err := proto.Open(gpub, r.Env) // verify BEFORE parsing/using
	if err != nil {
		return fail(fmt.Errorf("answer rejected: %w", err))
	}
	var ans proto.SessionAnswer
	if err := json.Unmarshal(raw, &ans); err != nil {
		return fail(err)
	}
	if ans.Type != proto.TypeSessionAnswer || ans.ReqNonce != off.Nonce || ans.Gateway != o.Gateway || ans.Device != c.ID.ID {
		return fail(errors.New("answer not bound to this offer"))
	}
	if err := ans.CheckFresh(time.UnixMilli(c.now())); err != nil {
		return fail(err)
	}
	if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: ans.SDP}); err != nil {
		return fail(err)
	}
	s.ID = ans.SessionID
	s.Answered = time.Now()
	return s, nil
}

func (s *Session) readTrack(t *webrtc.TrackRemote) {
	dep := &codecs.H264Packet{}
	var frame []byte
	for {
		pkt, _, err := t.ReadRTP()
		if err != nil {
			return
		}
		st := s.Stats
		st.mu.Lock()
		st.RTPPackets++
		if st.haveSeq {
			if d := pkt.SequenceNumber - st.lastSeq; d > 1 && d < 1000 {
				st.RTPLost += uint64(d - 1)
			}
		}
		st.lastSeq, st.haveSeq = pkt.SequenceNumber, true
		st.mu.Unlock()
		payload, err := dep.Unmarshal(pkt.Payload)
		if err == nil && len(payload) > 0 {
			frame = append(frame, payload...)
		}
		if pkt.Marker {
			s.onFrame(frame, pkt)
			frame = frame[:0]
		}
	}
}

func (s *Session) onFrame(annexb []byte, pkt *rtp.Packet) {
	now := time.Now()
	key := false
	var lat time.Duration
	forEachNALU(annexb, func(n []byte) {
		if len(n) == 0 {
			return
		}
		switch n[0] & 0x1f {
		case 5:
			key = true
		case 6:
			if d, ok := parseLatencySEI(n, now); ok {
				lat = d
			}
		}
	})
	st := s.Stats
	st.mu.Lock()
	defer st.mu.Unlock()
	st.Frames++
	st.Bytes += uint64(len(annexb))
	if key {
		st.Keyframes++
	}
	if st.FirstFrame.IsZero() {
		st.FirstFrame = now
	}
	st.LastFrame = now
	if lat > 0 && len(st.LatSamples) < 100000 {
		st.LatSamples = append(st.LatSamples, lat)
	}
}

func forEachNALU(b []byte, f func([]byte)) {
	start := -1
	for i := 0; i+3 <= len(b); i++ {
		if b[i] == 0 && b[i+1] == 0 && (b[i+2] == 1 || (i+3 < len(b) && b[i+2] == 0 && b[i+3] == 1)) {
			if start >= 0 {
				end := i
				f(b[start:end])
			}
			if b[i+2] == 1 {
				i += 2
			} else {
				i += 3
			}
			start = i + 1
		}
	}
	if start >= 0 && start < len(b) {
		f(b[start:])
	}
}

var latencyUUID = []byte{0xec, 0x11, 0x9e, 0x5e, 0x1a, 0x7e, 0x4c, 0x79, 0x8a, 0x55, 0x0c, 0xc7, 0x1e, 0x55, 0xa1, 0x01}

func parseLatencySEI(n []byte, now time.Time) (time.Duration, bool) {
	// remove emulation prevention bytes
	rb := make([]byte, 0, len(n))
	zeros := 0
	for _, b := range n[1:] {
		if zeros >= 2 && b == 3 {
			zeros = 0
			continue
		}
		rb = append(rb, b)
		if b == 0 {
			zeros++
		} else {
			zeros = 0
		}
	}
	if len(rb) < 2+16+8 || rb[0] != 5 {
		return 0, false
	}
	p := rb[2:]
	if !bytes.Equal(p[:16], latencyUUID) {
		return 0, false
	}
	var ns uint64
	for _, b := range p[16:24] {
		ns = ns<<8 | uint64(b)
	}
	return now.Sub(time.Unix(0, int64(ns))), true
}

type rpcResp struct {
	ID     int64           `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  string          `json:"error"`
}

// RPC calls a gateway method over the end-to-end data channel.
func (s *Session) RPC(ctx context.Context, method string, params any, out any) error {
	select {
	case <-s.dcOpen:
	case <-ctx.Done():
		return ctx.Err()
	}
	s.rpcMu.Lock()
	s.rpcSeq++
	id := s.rpcSeq
	ch := make(chan rpcResp, 1)
	s.rpcWait[id] = ch
	s.rpcMu.Unlock()
	b, _ := json.Marshal(map[string]any{"id": id, "method": method, "params": params})
	if err := s.DC.Send(b); err != nil {
		return err
	}
	select {
	case r := <-ch:
		if r.Error != "" {
			return errors.New(r.Error)
		}
		if out != nil {
			return json.Unmarshal(r.Result, out)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// WaitConnected waits for the peer connection to connect.
func (s *Session) WaitConnected(ctx context.Context) error {
	for {
		switch s.PC.ConnectionState() {
		case webrtc.PeerConnectionStateConnected:
			return nil
		case webrtc.PeerConnectionStateFailed, webrtc.PeerConnectionStateClosed:
			return errors.New("peer connection " + s.PC.ConnectionState().String())
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// Close sends a signed close and closes the peer connection.
func (s *Session) Close(ctx context.Context) {
	if s.closed.Swap(true) {
		return
	}
	cl := proto.SessionClose{Header: proto.Header{Type: proto.TypeSessionClose, Gateway: s.gw, Device: s.c.ID.ID, TS: s.c.now(), Nonce: proto.NewNonce()}, SessionID: s.ID}
	if env, err := proto.Seal(s.c.ID.Key, cl); err == nil {
		_ = s.c.Do(ctx, "POST", "/api/gateways/"+s.gw+"/close", map[string]any{"env": env}, nil)
	}
	_ = s.PC.Close()
}

// SaveState writes pins and token (0600).
func (c *Client) SaveState(path, keyPath string) error {
	b, _ := json.MarshalIndent(State{DeviceKeyPath: keyPath, Pins: c.Pins, Token: c.Token}, "", "  ")
	return os.WriteFile(path, b, 0o600)
}

// LoadState reads pins and token.
func (c *Client) LoadState(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	if st.Pins != nil {
		c.Pins = st.Pins
	}
	c.Token = st.Token
	return nil
}
