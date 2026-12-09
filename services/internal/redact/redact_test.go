package redact

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"testing"
)

func TestString(t *testing.T) {
	enc := (&url.URL{Scheme: "rtsp", Host: "10.0.0.5:554", Path: "/stream1", User: url.UserPassword("admin", "p@ss/w:rd x")}).String()
	cases := []struct {
		name   string
		in     string
		leaks  []string
		keeps  []string
	}{
		{"rtsp url", "dial rtsp://admin:S3cretPw@192.168.1.201:554/stream1 failed", []string{"S3cretPw", "admin:"}, []string{"192.168.1.201:554/stream1"}},
		{"url-encoded special chars", "open " + enc, []string{"p%40ss", "w:rd", "%2Fw"}, []string{"10.0.0.5:554"}},
		{"http url", "GET https://u:tok3n@example.invalid/x", []string{"tok3n"}, []string{"example.invalid/x"}},
		{"empty password", "rtsp://admin:@h/x", []string{"admin:@"}, []string{"h/x"}},
		{"query", "url ?user=a&password=Hunter22&x=1", []string{"Hunter22"}, []string{"x=1"}},
		{"kv colon", `{"secret": "abc123def"}`, []string{"abc123def"}, nil},
		{"kv token", "token=eyJhbGciOi.payload.sig rest", []string{"eyJhbGciOi"}, []string{"rest"}},
		{"api key", "apikey: KKKKKKKK", []string{"KKKKKKKK"}, nil},
		{"pwd upper", "PWD=Zz9zZz9z", []string{"Zz9zZz9z"}, nil},
		{"authorization basic", "Authorization: Basic YWRtaW46cGFzcw==\r\nHost: x", []string{"YWRtaW46cGFzcw"}, []string{"Host: x"}},
		{"authorization digest", `authorization=Digest username="admin", response="abcdef0123"`, []string{"abcdef0123"}, nil},
		{"authorization bearer", "Authorization: Bearer abc.def.ghi", []string{"abc.def.ghi"}, nil},
		{"wsse", `<wsse:Password Type="...#PasswordDigest">dGVzdGRpZ2VzdA==</wsse:Password>`, []string{"dGVzdGRpZ2VzdA"}, []string{"</wsse:Password>"}},
		{"wsse no ns", `<Password>plainpw1</Password>`, []string{"plainpw1"}, nil},
		{"clean text", "camera CAM-01 connected in 120ms", nil, []string{"camera CAM-01 connected in 120ms"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := String(c.in)
			for _, l := range c.leaks {
				if strings.Contains(out, l) {
					t.Errorf("leaked %q in %q", l, out)
				}
			}
			for _, k := range c.keeps {
				if !strings.Contains(out, k) {
					t.Errorf("over-redacted: %q missing from %q", k, out)
				}
			}
		})
	}
}

func TestRegisterSecret(t *testing.T) {
	RegisterSecret("abc") // too short: ignored
	RegisterSecret("Xy7-unique-camera-pw")
	RegisterSecret("Xy7-unique-camera-pw") // duplicate ok
	if out := String("label abc stays"); out != "label abc stays" {
		t.Fatalf("short secret applied: %q", out)
	}
	out := String("error: camera said Xy7-unique-camera-pw was wrong")
	if strings.Contains(out, "Xy7-unique-camera-pw") {
		t.Fatalf("registered secret leaked: %q", out)
	}
	if Error(nil) != "" {
		t.Fatal("Error(nil)")
	}
	if strings.Contains(Error(fmt.Errorf("wrap: %w", errors.New("pw Xy7-unique-camera-pw"))), "Xy7") {
		t.Fatal("wrapped error leaked")
	}
}

type secretStringer struct{}

func (secretStringer) String() string { return "rtsp://admin:LeakMe99@h/x" }

func TestHandler(t *testing.T) {
	RegisterSecret("RegSecret-1234")
	var buf bytes.Buffer
	log := slog.New(NewHandler(slog.NewJSONHandler(&buf, nil)))
	log = log.With("ctx_url", "rtsp://u:WithAttrsPw@h/x")
	log.WithGroup("grp").Info("connect rtsp://admin:MsgPw123@h/s failed",
		"err", errors.New("dial rtsp://admin:ErrPw456@h: refused"),
		"url", "rtsp://admin:AttrPw789@h/x",
		"any", secretStringer{},
		"note", "contains RegSecret-1234",
		slog.Group("inner", "authz", "Authorization: Bearer GrpTok777"),
		"n", 42,
	)
	out := buf.String()
	for _, l := range []string{"MsgPw123", "ErrPw456", "AttrPw789", "LeakMe99", "RegSecret-1234", "GrpTok777", "WithAttrsPw"} {
		if strings.Contains(out, l) {
			t.Errorf("leaked %s in %s", l, out)
		}
	}
	if !strings.Contains(out, `"n":42`) {
		t.Errorf("non-string attr altered: %s", out)
	}
}

// A value logged under a credential-like key must be redacted even if it does not look like a
// credential by itself (e.g. log.Info("x", "password", pw)).
func TestHandlerSensitiveKeys(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(NewHandler(slog.NewJSONHandler(&buf, nil)))
	log.Info("cfg", "password", "Plain1Value", "enroll_token", "Plain2Value", "Secret", "Plain3Value", "camera", "CAM-01")
	out := buf.String()
	for _, l := range []string{"Plain1Value", "Plain2Value", "Plain3Value"} {
		if strings.Contains(out, l) {
			t.Errorf("value under sensitive key leaked: %s in %s", l, out)
		}
	}
	if !strings.Contains(out, "CAM-01") {
		t.Errorf("over-redaction: %s", out)
	}
}
