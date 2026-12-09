package gateway

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"eclipse.local/cctv/internal/proto"
	"eclipse.local/cctv/internal/recording"
)

// HandlePair processes a pairing request envelope (self-signed by the new device key).
func (g *Gateway) HandlePair(env *proto.Envelope) (*proto.Envelope, error) {
	hdr, err := proto.PeekHeader(env)
	if err != nil {
		return nil, ErrPairingRejected
	}
	raw, err := proto.UnB64(env.Payload)
	if err != nil {
		return nil, ErrPairingRejected
	}
	var req proto.PairRequest
	if err := json.Unmarshal(raw, &req); err != nil || req.Type != proto.TypePairRequest || req.Gateway != g.ID.ID {
		return nil, ErrPairingRejected
	}
	spki, err := proto.UnB64(req.DeviceSPKI)
	if err != nil {
		return nil, ErrPairingRejected
	}
	pub, err := proto.ParseSPKI(spki)
	if err != nil {
		return nil, ErrPairingRejected
	}
	// proof of possession of the device key
	if _, err := proto.Open(pub, env); err != nil {
		return nil, ErrPairingRejected
	}
	if err := req.CheckFresh(time.Now()); err != nil || !g.nonces.Use("pair|"+req.Nonce) {
		return nil, ErrReplay
	}
	proof, err := proto.UnB64(req.Proof)
	if err != nil {
		return nil, ErrPairingRejected
	}
	dev, err := g.ACL.CompletePairing(g.ID.ID, hdr.Device, spki, req.Nonce, proof, req.DeviceName)
	if err != nil {
		g.Events.Security("pairing_failed", hdr.Device, "")
		g.Log.Warn("pairing rejected", "device", hdr.Device)
		return nil, ErrPairingRejected
	}
	g.Events.Security("pairing_completed", dev.ID, dev.Role)
	g.Log.Info("device paired", "device", dev.ID, "role", dev.Role, "name", dev.Name)
	res := proto.PairResult{
		Header:      proto.Header{Type: proto.TypePairResult, Gateway: g.ID.ID, Device: dev.ID, TS: proto.Now(), Nonce: proto.NewNonce()},
		GatewaySPKI: proto.B64(g.ID.SPKI), Role: dev.Role, Cameras: dev.Cameras, ReqNonce: req.Nonce,
	}
	return proto.Seal(g.ID.Key, res)
}

type rpcReq struct {
	ID     int64           `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

type rpcResp struct {
	ID     int64  `json:"id"`
	Result any    `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
}

// CameraView is the RPC representation of a camera (no credentials, no host by default).
type CameraView struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Vendor    string         `json:"vendor,omitempty"`
	Model     string         `json:"model,omitempty"`
	Group     string         `json:"group,omitempty"`
	Synthetic bool           `json:"synthetic"`
	Record    bool           `json:"record"`
	Motion    bool           `json:"motion_events"`
	Health    *CameraHealth  `json:"health,omitempty"`
	Streams   map[string]any `json:"streams,omitempty"`
}

// HandleRPC executes one JSON-RPC request from an authenticated control channel.
// Authorisation is re-evaluated on every call against the current ACL.
func (g *Gateway) HandleRPC(deviceID string, data []byte) []byte {
	var req rpcReq
	if len(data) > 64<<10 || json.Unmarshal(data, &req) != nil {
		b, _ := json.Marshal(rpcResp{Error: "bad request"})
		return b
	}
	res, err := g.rpc(deviceID, &req)
	out := rpcResp{ID: req.ID, Result: res}
	if err != nil {
		out.Error = err.Error()
	}
	b, _ := json.Marshal(out)
	return b
}

var errForbidden = errors.New("forbidden")

func (g *Gateway) rpc(deviceID string, req *rpcReq) (any, error) {
	_, dev, err := g.ACL.PublicKey(deviceID)
	if err != nil {
		return nil, errForbidden
	}
	admin := dev.Role == RoleAdmin
	var p struct {
		Camera  string   `json:"camera"`
		ID      string   `json:"id"`
		Cameras []string `json:"cameras"`
		Role    string   `json:"role"`
		Limit   int      `json:"limit"`
		Since   int64    `json:"since"`
	}
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, errors.New("bad params")
		}
	}
	switch req.Method {
	case "gateway.info":
		up, _ := g.CloudState()
		return map[string]any{
			"gateway_id": g.ID.ID, "version": Version, "uptime_s": int(time.Since(g.Started).Seconds()),
			"time": time.Now().UTC(), "cloud_connected": up,
			"me": map[string]any{"id": dev.ID, "name": dev.Name, "role": dev.Role, "cameras": dev.Cameras},
		}, nil
	case "cameras.list":
		var out []CameraView
		for i := range g.Cfg.Cameras {
			c := &g.Cfg.Cameras[i]
			if !c.Enabled || !dev.MayView(c.ID) {
				continue
			}
			v := CameraView{ID: c.ID, Name: c.Name, Vendor: c.Vendor, Model: c.Model, Group: c.Group, Synthetic: c.Synthetic,
				Record: c.Record, Motion: c.MotionEvents, Health: g.Health(c.ID), Streams: map[string]any{}}
			for _, st := range []string{"main", "sub"} {
				if s, ok := g.sourceStats(c.ID, st); ok {
					v.Streams[st] = s
				}
			}
			out = append(out, v)
		}
		return out, nil
	case "events.list":
		if p.Camera != "" && !dev.MayView(p.Camera) {
			return nil, errForbidden
		}
		lim := p.Limit
		if lim <= 0 || lim > 500 {
			lim = 200
		}
		evs := g.Events.List(p.Camera, time.UnixMilli(p.Since), lim, func(cam string) bool { return dev.MayView(cam) })
		return evs, nil
	case "recordings.list":
		if !dev.MayView(p.Camera) {
			return nil, errForbidden
		}
		segs, err := recording.List(g.Cfg.RecordingsDir, p.Camera)
		if err != nil {
			return nil, err
		}
		if len(segs) > 500 {
			segs = segs[:500]
		}
		return segs, nil
	case "security.log":
		if !admin {
			return nil, errForbidden
		}
		return g.Events.ListSecurity(200), nil
	case "devices.list":
		if !admin {
			return nil, errForbidden
		}
		return g.ACL.List(), nil
	case "devices.revoke":
		// Deny-only operation: allowed remotely. Granting operations (pairing codes, camera
		// allowlist changes, un-suspend) are deliberately NOT exposed over any remote channel
		// (supervisor finding F-01): they require the gateway CLI / local console.
		if !admin {
			return nil, errForbidden
		}
		if err := g.ACL.Revoke(p.ID); err != nil {
			return nil, err
		}
		g.Events.Security("device_revoked", p.ID, "by "+dev.ID)
		receipt, err := proto.Seal(g.ID.Key, map[string]any{
			"type": "revoke.receipt", "gw": g.ID.ID, "revoked": p.ID, "by": dev.ID, "ts": proto.Now(), "acl_version": g.ACL.Version(),
		})
		if err != nil {
			return nil, err
		}
		return map[string]any{"revoked": p.ID, "receipt": receipt}, nil
	case "sessions.list":
		if !admin {
			return nil, errForbidden
		}
		return g.rtc.Sessions(), nil
	case "stats.system":
		if !admin {
			return nil, errForbidden
		}
		return map[string]any{"sources": g.SourceStats(), "sessions": len(g.rtc.Sessions())}, nil
	default:
		return nil, errors.New("unknown method")
	}
}

// allowedCameras returns the camera IDs a device may view (helper for tests).
func (g *Gateway) allowedCameras(dev *Device) []string {
	var out []string
	for _, c := range g.Cfg.Cameras {
		if dev.MayView(c.ID) {
			out = append(out, c.ID)
		}
	}
	slices.Sort(out)
	return out
}
