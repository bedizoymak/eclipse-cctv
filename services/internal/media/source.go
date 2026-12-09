// Package media implements camera ingest: one shared RTSP connection per camera stream,
// H.264 access-unit extraction (no decoding, no transcoding) and fan-out to subscribers.
package media

import (
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bluenviron/gortsplib/v5"
	"github.com/bluenviron/gortsplib/v5/pkg/base"
	"github.com/bluenviron/gortsplib/v5/pkg/description"
	"github.com/bluenviron/gortsplib/v5/pkg/format"
	"github.com/bluenviron/gortsplib/v5/pkg/format/rtph264"
	"github.com/bluenviron/gortsplib/v5/pkg/liberrors"
	"github.com/bluenviron/mediacommon/v2/pkg/codecs/h264"
	"github.com/pion/rtp"

	"eclipse.local/cctv/internal/redact"
)

// AccessUnit is one H.264 access unit (all NAL units of a picture).
type AccessUnit struct {
	PTS   time.Duration // presentation time relative to stream start
	NALUs [][]byte
	Key   bool      // IDR (SPS/PPS are prepended by the source)
	Recv  time.Time // wall clock when completed
	// Cached marks units replayed from the GOP cache to a new subscriber (fast start).
	Cached bool
}

// State of a source.
type State string

const (
	StateIdle        State = "idle"
	StateConnecting  State = "connecting"
	StateStreaming   State = "streaming"
	StateBackoff     State = "backoff"
	StateAuthFailed  State = "auth_failed"
	StateUnsupported State = "codec_unsupported"
)

// URLFunc builds the RTSP URL (credentials included) in memory at connect time.
type URLFunc func() (string, error)

// Options tune a source.
type Options struct {
	IdleTimeout     time.Duration // close upstream this long after the last subscriber leaves
	MinBackoff      time.Duration
	MaxBackoff      time.Duration
	AuthBackoff     time.Duration // after 401: protects camera accounts from lockout
	ReadTimeout     time.Duration
	SubscriberQueue int
}

// DefaultOptions are production defaults.
func DefaultOptions() Options {
	return Options{
		IdleTimeout: 30 * time.Second, MinBackoff: time.Second, MaxBackoff: 30 * time.Second,
		AuthBackoff: 10 * time.Minute, ReadTimeout: 10 * time.Second, SubscriberQueue: 120,
	}
}

// Stats is a point-in-time view of a source.
type Stats struct {
	Camera         string    `json:"camera"`
	Stream         string    `json:"stream"`
	State          State     `json:"state"`
	Codec          string    `json:"codec,omitempty"`
	Width          int       `json:"width,omitempty"`
	Height         int       `json:"height,omitempty"`
	FPS            float64   `json:"fps"`
	BitrateKbps    float64   `json:"bitrate_kbps"`
	Subscribers    int       `json:"subscribers"`
	Frames         uint64    `json:"frames"`
	Keyframes      uint64    `json:"keyframes"`
	Dropped        uint64    `json:"dropped_frames"`
	RTPLost        uint64    `json:"rtp_lost"`
	Reconnects     uint64    `json:"reconnects"`
	ConnectMs      int64     `json:"connect_ms"` // last: dial → first keyframe
	LastFrame      time.Time `json:"last_frame,omitempty"`
	LastError      string    `json:"last_error,omitempty"`
	GOPms          int64     `json:"gop_ms,omitempty"`
	UpstreamOpened time.Time `json:"upstream_opened,omitempty"`
}

// Source is one camera stream with lazily managed upstream.
type Source struct {
	camera, stream string
	urlFn          URLFunc
	opt            Options
	log            *slog.Logger

	mu        sync.Mutex
	subs      map[*Subscriber]struct{}
	pinned    int // subscribers that keep the upstream alive regardless of idle (recording)
	running   bool
	wake      chan struct{}
	stats     Stats
	sps, pps  []byte
	lastKeyAt time.Duration
	gop       []*AccessUnit // units since the last keyframe (fast start for new viewers)

	// rolling rate window
	winStart time.Time
	winBytes uint64
	winFrame uint64

	closed atomic.Bool
}

// NewSource creates a source; nothing connects until the first Subscribe.
func NewSource(camera, stream string, urlFn URLFunc, opt Options, log *slog.Logger) *Source {
	return &Source{
		camera: camera, stream: stream, urlFn: urlFn, opt: opt, log: log.With("camera", camera, "stream", stream),
		subs: map[*Subscriber]struct{}{}, wake: make(chan struct{}, 1),
		stats: Stats{Camera: camera, Stream: stream, State: StateIdle},
	}
}

// Subscriber receives access units. It starts at the next keyframe.
type Subscriber struct {
	src     *Source
	name    string
	C       chan *AccessUnit
	started bool
	waitKey bool
	dropped atomic.Uint64
	once    sync.Once
	pinned  bool
}

// Subscribe adds a subscriber. pinned subscribers (recorders) keep the upstream open.
func (s *Source) Subscribe(name string, pinned bool) *Subscriber {
	sub := &Subscriber{src: s, name: name, C: make(chan *AccessUnit, s.opt.SubscriberQueue), waitKey: true, pinned: pinned}
	s.mu.Lock()
	s.subs[sub] = struct{}{}
	if pinned {
		s.pinned++
	}
	// Fast start: replay the current GOP (from the last keyframe) so a new viewer does not wait
	// for the next IDR (Tapo cameras send one every ~3 s). Units are marked Cached so the
	// WebRTC writer can compress their timing.
	if !pinned && len(s.gop) > 0 && len(s.gop) < cap(sub.C)/2 {
		for _, u := range s.gop {
			cp := *u
			cp.Cached = true
			sub.C <- &cp
		}
		sub.waitKey = false
	}
	s.stats.Subscribers = len(s.subs)
	if !s.running && !s.closed.Load() {
		s.running = true
		go s.run()
	}
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return sub
}

// Close detaches the subscriber.
func (sub *Subscriber) Close() {
	sub.once.Do(func() {
		s := sub.src
		s.mu.Lock()
		delete(s.subs, sub)
		if sub.pinned {
			s.pinned--
		}
		s.stats.Subscribers = len(s.subs)
		s.mu.Unlock()
		close(sub.C)
	})
}

// Dropped returns frames dropped for this subscriber due to back-pressure.
func (sub *Subscriber) Dropped() uint64 { return sub.dropped.Load() }

// Stats returns a copy of the current statistics.
func (s *Source) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stats
	if !st.LastFrame.IsZero() && time.Since(st.LastFrame) > 5*time.Second {
		st.FPS, st.BitrateKbps = 0, 0
	}
	return st
}

// Shutdown stops the source permanently.
func (s *Source) Shutdown() {
	s.closed.Store(true)
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Source) setState(st State, errText string) {
	s.mu.Lock()
	s.stats.State = st
	if errText != "" {
		s.stats.LastError = errText
	}
	s.mu.Unlock()
}

func (s *Source) wanted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.subs) > 0 && !s.closed.Load()
}

func (s *Source) run() {
	backoff := s.opt.MinBackoff
	for {
		if !s.wanted() {
			// linger for IdleTimeout before giving up the upstream
			if !s.waitForSubscribers(s.opt.IdleTimeout) {
				s.mu.Lock()
				s.running = false
				s.stats.State = StateIdle
				s.stats.FPS, s.stats.BitrateKbps = 0, 0
				s.mu.Unlock()
				return
			}
		}
		started := time.Now()
		err := s.session()
		if s.closed.Load() {
			s.setState(StateIdle, "")
			s.mu.Lock()
			s.running = false
			s.mu.Unlock()
			return
		}
		s.mu.Lock()
		s.gop = nil // never replay frames from a previous upstream connection
		s.mu.Unlock()
		if errors.Is(err, errNoSubscribers) {
			continue
		}
		var wait time.Duration
		var bad liberrors.ErrClientBadStatusCode
		switch {
		case errors.As(err, &bad) && bad.Code == base.StatusUnauthorized:
			s.setState(StateAuthFailed, "authentication failed (401); waiting before retry to avoid account lockout")
			wait = s.opt.AuthBackoff
		case errors.Is(err, errUnsupportedCodec):
			s.setState(StateUnsupported, redact.Error(err))
			wait = s.opt.AuthBackoff
		default:
			s.setState(StateBackoff, redact.Error(err))
			if time.Since(started) > 60*time.Second {
				backoff = s.opt.MinBackoff // healthy for a while: reset
			}
			wait = backoff + time.Duration(rand.Int64N(int64(backoff/2)+1))
			backoff *= 2
			if backoff > s.opt.MaxBackoff {
				backoff = s.opt.MaxBackoff
			}
		}
		s.log.Warn("upstream ended", "err", redact.Error(err), "retry_in", wait.Round(time.Millisecond).String())
		s.mu.Lock()
		s.stats.Reconnects++
		s.mu.Unlock()
		if !s.sleepOrWake(wait) {
			s.mu.Lock()
			s.running = false
			s.stats.State = StateIdle
			s.mu.Unlock()
			return
		}
	}
}

// sleepOrWake sleeps d; returns false if there are no subscribers anymore.
func (s *Source) sleepOrWake(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			return s.wanted()
		case <-s.wake:
			if s.closed.Load() {
				return false
			}
		}
	}
}

func (s *Source) waitForSubscribers(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			return s.wanted()
		case <-s.wake:
			if s.closed.Load() {
				return false
			}
			if s.wanted() {
				return true
			}
		}
	}
}

var (
	errNoSubscribers    = errors.New("no subscribers")
	errUnsupportedCodec = errors.New("stream codec is not H.264 (WebRTC passthrough requires H.264; transcoding is disabled)")
)

func (s *Source) session() error {
	s.setState(StateConnecting, "")
	rawURL, err := s.urlFn()
	if err != nil {
		return err
	}
	u, err := base.ParseURL(rawURL)
	if err != nil {
		return fmt.Errorf("invalid stream url: %s", redact.Error(err))
	}
	tcp := gortsplib.ProtocolTCP
	c := gortsplib.Client{
		Scheme: u.Scheme, Host: u.Host, Protocol: &tcp,
		ReadTimeout: s.opt.ReadTimeout, WriteTimeout: s.opt.ReadTimeout,
		UserAgent: "EclipseGateway/0.1",
	}
	dialStart := time.Now()
	if err := c.Start(); err != nil {
		return err
	}
	defer c.Close()

	desc, _, err := c.Describe(u)
	if err != nil {
		return err
	}
	var forma *format.H264
	medi := desc.FindFormat(&forma)
	if medi == nil {
		codecs := []string{}
		for _, m := range desc.Medias {
			if m.Type == description.MediaTypeVideo {
				for _, f := range m.Formats {
					codecs = append(codecs, f.Codec())
				}
			}
		}
		s.mu.Lock()
		s.stats.Codec = strings.Join(codecs, ",")
		s.mu.Unlock()
		return fmt.Errorf("%w: found %v", errUnsupportedCodec, codecs)
	}
	dec, err := forma.CreateDecoder()
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.stats.Codec = "H264"
	if forma.SPS != nil {
		s.sps = append([]byte(nil), forma.SPS...)
		s.applySPS(forma.SPS)
	}
	if forma.PPS != nil {
		s.pps = append([]byte(nil), forma.PPS...)
	}
	s.mu.Unlock()

	// Only the video media is set up. Audio (camera microphone) is never requested.
	if _, err := c.Setup(desc.BaseURL, medi, 0, 0); err != nil {
		return err
	}

	firstKey := true
	c.OnPacketRTP(medi, forma, func(pkt *rtp.Packet) {
		pts, ok := c.PacketPTS(medi, pkt)
		if !ok {
			return
		}
		au, err := dec.Decode(pkt)
		if err != nil {
			if !errors.Is(err, rtph264.ErrMorePacketsNeeded) && !errors.Is(err, rtph264.ErrNonStartingPacketAndNoPrevious) {
				s.log.Debug("rtp decode", "err", err.Error())
			}
			return
		}
		ptsD := time.Duration(pts) * time.Second / 90000
		if s.deliver(au, ptsD) && firstKey {
			firstKey = false
			s.mu.Lock()
			s.stats.ConnectMs = time.Since(dialStart).Milliseconds()
			s.stats.State = StateStreaming
			s.stats.LastError = ""
			s.stats.UpstreamOpened = time.Now()
			s.mu.Unlock()
			s.log.Info("streaming", "connect_ms", time.Since(dialStart).Milliseconds())
		}
	})
	c.OnPacketsLost = func(lost uint64) {
		s.mu.Lock()
		s.stats.RTPLost += lost
		s.mu.Unlock()
	}
	if _, err := c.Play(nil); err != nil {
		return err
	}

	// Watchdog: stop when no subscribers remain for IdleTimeout, or on Shutdown.
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	idleSince := time.Time{}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			return err
		case <-tick.C:
			if s.closed.Load() {
				return nil
			}
			if s.wanted() {
				idleSince = time.Time{}
				continue
			}
			if idleSince.IsZero() {
				idleSince = time.Now()
			} else if time.Since(idleSince) >= s.opt.IdleTimeout {
				s.log.Info("closing idle upstream")
				return errNoSubscribers
			}
		}
	}
}

func (s *Source) applySPS(b []byte) {
	var sps h264.SPS
	if err := sps.Unmarshal(b); err == nil {
		s.stats.Width, s.stats.Height = sps.Width(), sps.Height()
	}
}

// deliver processes one AU; returns true if it was a keyframe that was delivered.
func (s *Source) deliver(au [][]byte, pts time.Duration) bool {
	key := false
	var nalus [][]byte
	for _, n := range au {
		if len(n) == 0 {
			continue
		}
		switch h264.NALUType(n[0] & 0x1f) {
		case h264.NALUTypeSPS:
			s.mu.Lock()
			if !bytesEqual(s.sps, n) {
				s.sps = append([]byte(nil), n...)
				s.applySPS(n)
			}
			s.mu.Unlock()
			continue
		case h264.NALUTypePPS:
			s.mu.Lock()
			s.pps = append([]byte(nil), n...)
			s.mu.Unlock()
			continue
		case h264.NALUTypeAccessUnitDelimiter:
			continue
		case h264.NALUTypeIDR:
			key = true
		}
		nalus = append(nalus, n)
	}
	if len(nalus) == 0 {
		return false
	}
	now := time.Now()
	s.mu.Lock()
	if key {
		if s.sps == nil || s.pps == nil {
			s.mu.Unlock()
			return false
		}
		nalus = append([][]byte{s.sps, s.pps}, nalus...)
		if s.lastKeyAt > 0 && pts > s.lastKeyAt {
			s.stats.GOPms = (pts - s.lastKeyAt).Milliseconds()
		}
		s.lastKeyAt = pts
		s.stats.Keyframes++
	}
	size := 0
	for _, n := range nalus {
		size += len(n) + 4
	}
	s.stats.Frames++
	s.stats.LastFrame = now
	if s.winStart.IsZero() {
		s.winStart = now
	}
	s.winBytes += uint64(size)
	s.winFrame++
	if el := now.Sub(s.winStart); el >= 2*time.Second {
		s.stats.FPS = float64(s.winFrame) / el.Seconds()
		s.stats.BitrateKbps = float64(s.winBytes*8) / el.Seconds() / 1000
		s.winStart, s.winBytes, s.winFrame = now, 0, 0
	}
	unit := &AccessUnit{PTS: pts, NALUs: nalus, Key: key, Recv: now}
	if key {
		s.gop = append(s.gop[:0], unit)
	} else if len(s.gop) > 0 && len(s.gop) < 400 {
		s.gop = append(s.gop, unit)
	} else {
		s.gop = nil
	}
	for sub := range s.subs {
		if sub.waitKey {
			if !key {
				continue
			}
			sub.waitKey = false
		}
		select {
		case sub.C <- unit:
		default:
			// Back-pressure: drop and resynchronise on the next keyframe.
			sub.waitKey = true
			sub.dropped.Add(1)
			s.stats.Dropped++
		}
	}
	s.mu.Unlock()
	return key
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// AnnexB serialises NAL units with 4-byte start codes.
func AnnexB(nalus [][]byte) []byte {
	n := 0
	for _, x := range nalus {
		n += 4 + len(x)
	}
	out := make([]byte, 0, n)
	for _, x := range nalus {
		out = append(out, 0, 0, 0, 1)
		out = append(out, x...)
	}
	return out
}
