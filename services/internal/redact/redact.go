// Package redact removes credentials from strings before they are logged or returned.
package redact

import (
	"context"
	"log/slog"
	"regexp"
	"strings"
	"sync"
)

var (
	// scheme://user:pass@host  →  scheme://***:***@host
	reURLCreds = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^\s/@:]+:[^\s/@]*@`)
	// password=..., pass=..., pwd=..., secret=..., token=... (query strings, k=v logs)
	reKV = regexp.MustCompile(`(?i)\b(password|passwd|pass|pwd|secret|token|api_key|apikey|credential)(["']?\s*[=:]\s*["']?)[^\s"'&,;}]+`)
	// Authorization: Basic/Digest/Bearer ...
	// (to end of line: Digest parameters are quoted and include the password-derived response)
	reAuthz = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*)(basic|digest|bearer)\s+[^\r\n]+`)
	// attribute keys whose values are always secret, whatever they look like
	reSensitiveKey = regexp.MustCompile(`(?i)(password|passwd|pwd|secret|token|api_?key|credential|authorization|cookie)`)
	// WS-Security password elements
	reWSSE = regexp.MustCompile(`(?i)(<[a-z0-9]*:?password[^>]*>)[^<]*(</[a-z0-9]*:?password>)`)

	mu      sync.RWMutex
	secrets []string
)

// RegisterSecret adds a literal value (e.g. the camera password) that is always replaced.
// Values shorter than 4 characters are ignored to avoid mangling unrelated text.
func RegisterSecret(s string) {
	if len(s) < 4 {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	for _, x := range secrets {
		if x == s {
			return
		}
	}
	secrets = append(secrets, s)
}

// String returns s with credentials removed.
func String(s string) string {
	mu.RLock()
	for _, x := range secrets {
		s = strings.ReplaceAll(s, x, "***")
	}
	mu.RUnlock()
	s = reURLCreds.ReplaceAllString(s, "${1}***:***@")
	s = reAuthz.ReplaceAllString(s, "${1}${2} ***")
	s = reWSSE.ReplaceAllString(s, "${1}***${2}")
	s = reKV.ReplaceAllString(s, "${1}${2}***")
	return s
}

// Error returns the redacted error text ("" for nil).
func Error(err error) string {
	if err == nil {
		return ""
	}
	return String(err.Error())
}

// Handler wraps an slog.Handler and redacts the message and every string-valued attribute.
type Handler struct{ inner slog.Handler }

// NewHandler wraps h.
func NewHandler(h slog.Handler) *Handler { return &Handler{inner: h} }

// Enabled implements slog.Handler.
func (h *Handler) Enabled(ctx context.Context, l slog.Level) bool { return h.inner.Enabled(ctx, l) }

// Handle implements slog.Handler.
func (h *Handler) Handle(ctx context.Context, r slog.Record) error {
	nr := slog.NewRecord(r.Time, r.Level, String(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		nr.AddAttrs(redactAttr(a))
		return true
	})
	return h.inner.Handle(ctx, nr)
}

// WithAttrs implements slog.Handler.
func (h *Handler) WithAttrs(as []slog.Attr) slog.Handler {
	out := make([]slog.Attr, len(as))
	for i, a := range as {
		out[i] = redactAttr(a)
	}
	return &Handler{inner: h.inner.WithAttrs(out)}
}

// WithGroup implements slog.Handler.
func (h *Handler) WithGroup(name string) slog.Handler {
	return &Handler{inner: h.inner.WithGroup(name)}
}

func redactAttr(a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	if v.Kind() != slog.KindGroup && reSensitiveKey.MatchString(a.Key) {
		return slog.String(a.Key, "***")
	}
	switch v.Kind() {
	case slog.KindString:
		return slog.String(a.Key, String(v.String()))
	case slog.KindGroup:
		g := v.Group()
		out := make([]any, 0, len(g))
		for _, x := range g {
			out = append(out, redactAttr(x))
		}
		return slog.Group(a.Key, out...)
	case slog.KindAny:
		if e, ok := v.Any().(error); ok {
			return slog.String(a.Key, Error(e))
		}
		return slog.String(a.Key, String(v.String()))
	default:
		return a
	}
}
