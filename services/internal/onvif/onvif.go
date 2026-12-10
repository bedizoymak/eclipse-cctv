// Package onvif is a minimal, read-only ONVIF Profile S/T client: device information,
// capabilities, media profiles, stream URIs and PullPoint motion events.
// It never calls Set*/Reboot/Factory*/PTZ-move operations.
package onvif

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // SHA-1 is mandated by the WS-UsernameToken digest profile used by ONVIF.
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"strings"
	"time"

	"eclipse.local/cctv/internal/redact"
)

// Client talks to one ONVIF device.
type Client struct {
	DeviceURL  string // http://host:port/onvif/device_service
	Username   string
	Password   string
	HTTP       *http.Client
	clockDelta time.Duration // device time - local time

	mediaURL  string
	eventsURL string
	ptzURL    string
}

// ErrUnauthorized indicates the device rejected the credentials.
var ErrUnauthorized = errors.New("onvif: unauthorized")

// New returns a client with sane timeouts.
func New(host string, port int, user, pass string) *Client {
	return &Client{
		DeviceURL: fmt.Sprintf("http://%s:%d/onvif/device_service", host, port),
		Username:  user, Password: pass,
		HTTP: &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // never forward authenticated SOAP to another host
		}},
	}
}

const envTpl = `<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tds="http://www.onvif.org/ver10/device/wsdl" xmlns:trt="http://www.onvif.org/ver10/media/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema" xmlns:tev="http://www.onvif.org/ver10/events/wsdl" xmlns:wsa="http://www.w3.org/2005/08/addressing">%s<s:Body>%s</s:Body></s:Envelope>`

func (c *Client) securityHeader(extra string) string {
	if c.Username == "" {
		if extra == "" {
			return ""
		}
		return "<s:Header>" + extra + "</s:Header>"
	}
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	created := time.Now().Add(c.clockDelta).UTC().Format("2006-01-02T15:04:05Z")
	h := sha1.New() //nolint:gosec
	h.Write(nonce)
	h.Write([]byte(created))
	h.Write([]byte(c.Password))
	digest := base64.StdEncoding.EncodeToString(h.Sum(nil))
	return `<s:Header>` + extra + `<wsse:Security s:mustUnderstand="1" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"><wsse:UsernameToken>` +
		`<wsse:Username>` + html.EscapeString(c.Username) + `</wsse:Username>` +
		`<wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">` + digest + `</wsse:Password>` +
		`<wsse:Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary">` + base64.StdEncoding.EncodeToString(nonce) + `</wsse:Nonce>` +
		`<wsu:Created>` + created + `</wsu:Created></wsse:UsernameToken></wsse:Security></s:Header>`
}

func (c *Client) call(ctx context.Context, url, body string, auth bool, extraHeader string, out any) error {
	hdr := ""
	if auth {
		hdr = c.securityHeader(extraHeader)
	} else if extraHeader != "" {
		hdr = "<s:Header>" + extraHeader + "</s:Header>"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(fmt.Sprintf(envTpl, hdr, body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/soap+xml; charset=utf-8")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return errors.New(redact.Error(err))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized || bytes.Contains(data, []byte("NotAuthorized")) {
		return ErrUnauthorized
	}
	if resp.StatusCode != http.StatusOK {
		var f soapFault
		_ = xml.Unmarshal(data, &f)
		reason := strings.TrimSpace(f.Body.Fault.Reason.Text)
		if reason == "" {
			reason = strings.TrimSpace(f.Body.Fault.Code.Subcode.Value)
		}
		return fmt.Errorf("onvif: HTTP %d %s", resp.StatusCode, redact.String(reason))
	}
	if out != nil {
		if err := xml.Unmarshal(data, out); err != nil {
			return fmt.Errorf("onvif: decode: %w", err)
		}
	}
	return nil
}

type soapFault struct {
	Body struct {
		Fault struct {
			Code struct {
				Subcode struct {
					Value string `xml:"Value"`
				} `xml:"Subcode"`
			} `xml:"Code"`
			Reason struct {
				Text string `xml:"Text"`
			} `xml:"Reason"`
		} `xml:"Fault"`
	} `xml:"Body"`
}

// SyncClock reads device time (unauthenticated) so WS-Security timestamps are accepted.
func (c *Client) SyncClock(ctx context.Context) (time.Time, error) {
	var r struct {
		Body struct {
			Resp struct {
				Info struct {
					UTC struct {
						Time struct {
							Hour   int `xml:"Hour"`
							Minute int `xml:"Minute"`
							Second int `xml:"Second"`
						} `xml:"Time"`
						Date struct {
							Year  int `xml:"Year"`
							Month int `xml:"Month"`
							Day   int `xml:"Day"`
						} `xml:"Date"`
					} `xml:"UTCDateTime"`
				} `xml:"SystemDateAndTime"`
			} `xml:"GetSystemDateAndTimeResponse"`
		} `xml:"Body"`
	}
	if err := c.call(ctx, c.DeviceURL, `<tds:GetSystemDateAndTime/>`, false, "", &r); err != nil {
		return time.Time{}, err
	}
	u := r.Body.Resp.Info.UTC
	if u.Date.Year < 2000 {
		return time.Time{}, nil
	}
	t := time.Date(u.Date.Year, time.Month(u.Date.Month), u.Date.Day, u.Time.Hour, u.Time.Minute, u.Time.Second, 0, time.UTC)
	c.clockDelta = time.Until(t)
	if c.clockDelta < 5*time.Second && c.clockDelta > -5*time.Second {
		c.clockDelta = 0
	}
	return t, nil
}

// DeviceInfo is GetDeviceInformation output.
type DeviceInfo struct {
	Manufacturer    string `json:"manufacturer"`
	Model           string `json:"model"`
	FirmwareVersion string `json:"firmware_version"`
	SerialNumber    string `json:"-"` // never exported (device identifier)
	HardwareID      string `json:"hardware_id"`
}

// GetDeviceInformation returns manufacturer/model/firmware.
func (c *Client) GetDeviceInformation(ctx context.Context) (*DeviceInfo, error) {
	var raw struct {
		Body struct {
			Resp struct {
				Manufacturer    string `xml:"Manufacturer"`
				Model           string `xml:"Model"`
				FirmwareVersion string `xml:"FirmwareVersion"`
				SerialNumber    string `xml:"SerialNumber"`
				HardwareID      string `xml:"HardwareId"`
			} `xml:"GetDeviceInformationResponse"`
		} `xml:"Body"`
	}
	if err := c.call(ctx, c.DeviceURL, `<tds:GetDeviceInformation/>`, true, "", &raw); err != nil {
		return nil, err
	}
	x := raw.Body.Resp
	return &DeviceInfo{Manufacturer: x.Manufacturer, Model: x.Model, FirmwareVersion: x.FirmwareVersion, SerialNumber: x.SerialNumber, HardwareID: x.HardwareID}, nil
}

// Capabilities summarises GetCapabilities.
type Capabilities struct {
	Media       bool `json:"media"`
	Events      bool `json:"events"`
	PTZ         bool `json:"ptz"`
	Imaging     bool `json:"imaging"`
	Analytics   bool `json:"analytics"`
	PullPoint   bool `json:"pullpoint"`
	RTPOverRTSP bool `json:"rtp_rtsp_tcp"`
}

// GetCapabilities discovers service endpoints.
func (c *Client) GetCapabilities(ctx context.Context) (*Capabilities, error) {
	var r struct {
		Body struct {
			Resp struct {
				Caps struct {
					Analytics struct {
						XAddr string `xml:"XAddr"`
					} `xml:"Analytics"`
					Events struct {
						XAddr     string `xml:"XAddr"`
						PullPoint string `xml:"WSPullPointSupport"`
					} `xml:"Events"`
					Imaging struct {
						XAddr string `xml:"XAddr"`
					} `xml:"Imaging"`
					Media struct {
						XAddr string `xml:"XAddr"`
						Strm  struct {
							RTPRTSPTCP string `xml:"RTP_RTSP_TCP"`
						} `xml:"StreamingCapabilities"`
					} `xml:"Media"`
					PTZ struct {
						XAddr string `xml:"XAddr"`
					} `xml:"PTZ"`
				} `xml:"Capabilities"`
			} `xml:"GetCapabilitiesResponse"`
		} `xml:"Body"`
	}
	if err := c.call(ctx, c.DeviceURL, `<tds:GetCapabilities><tds:Category>All</tds:Category></tds:GetCapabilities>`, true, "", &r); err != nil {
		return nil, err
	}
	k := r.Body.Resp.Caps
	c.mediaURL, c.eventsURL, c.ptzURL = c.fixXAddr(k.Media.XAddr), c.fixXAddr(k.Events.XAddr), c.fixXAddr(k.PTZ.XAddr)
	return &Capabilities{
		Media: k.Media.XAddr != "", Events: k.Events.XAddr != "", PTZ: k.PTZ.XAddr != "",
		Imaging: k.Imaging.XAddr != "", Analytics: k.Analytics.XAddr != "",
		PullPoint:   strings.EqualFold(k.Events.PullPoint, "true"),
		RTPOverRTSP: strings.EqualFold(k.Media.Strm.RTPRTSPTCP, "true"),
	}, nil
}

// fixXAddr keeps the path of an advertised XAddr but uses the host we actually reached
// (devices behind NAT or with stale IPs often advertise wrong hosts).
func (c *Client) fixXAddr(x string) string {
	if x == "" {
		return ""
	}
	i := strings.Index(x, "://")
	if i < 0 {
		return x
	}
	rest := x[i+3:]
	j := strings.Index(rest, "/")
	path := "/"
	if j >= 0 {
		path = rest[j:]
	}
	base := c.DeviceURL[:strings.Index(c.DeviceURL[7:], "/")+7]
	return base + path
}

// Profile is a media profile with its video encoder configuration.
type Profile struct {
	Token      string  `json:"profile_token"`
	Name       string  `json:"name"`
	Encoding   string  `json:"encoding"`
	Width      int     `json:"width"`
	Height     int     `json:"height"`
	FrameRate  float64 `json:"frame_rate"`
	BitrateKbs int     `json:"bitrate_kbps"`
	GovLength  int     `json:"gov_length"`
	H264Prof   string  `json:"h264_profile,omitempty"`
	StreamPath string  `json:"stream_path,omitempty"` // path of GetStreamUri (credentials never included)
}

// GetProfiles lists media profiles (Media1 service).
func (c *Client) GetProfiles(ctx context.Context) ([]Profile, error) {
	url := c.mediaURL
	if url == "" {
		url = c.DeviceURL
	}
	var r struct {
		Body struct {
			Resp struct {
				Profiles []struct {
					Token string `xml:"token,attr"`
					Name  string `xml:"Name"`
					VEC   struct {
						Encoding   string `xml:"Encoding"`
						Resolution struct {
							Width  int `xml:"Width"`
							Height int `xml:"Height"`
						} `xml:"Resolution"`
						Rate struct {
							FrameRate float64 `xml:"FrameRateLimit"`
							Bitrate   int     `xml:"BitrateLimit"`
						} `xml:"RateControl"`
						H264 struct {
							Gov     int    `xml:"GovLength"`
							Profile string `xml:"H264Profile"`
						} `xml:"H264"`
					} `xml:"VideoEncoderConfiguration"`
				} `xml:"Profiles"`
			} `xml:"GetProfilesResponse"`
		} `xml:"Body"`
	}
	if err := c.call(ctx, url, `<trt:GetProfiles/>`, true, "", &r); err != nil {
		return nil, err
	}
	var out []Profile
	for _, p := range r.Body.Resp.Profiles {
		out = append(out, Profile{
			Token: p.Token, Name: p.Name, Encoding: p.VEC.Encoding,
			Width: p.VEC.Resolution.Width, Height: p.VEC.Resolution.Height,
			FrameRate: p.VEC.Rate.FrameRate, BitrateKbs: p.VEC.Rate.Bitrate,
			GovLength: p.VEC.H264.Gov, H264Prof: p.VEC.H264.Profile,
		})
	}
	return out, nil
}

// GetStreamURIPath returns the RTSP path for a profile (without host or credentials).
func (c *Client) GetStreamURIPath(ctx context.Context, token string) (string, error) {
	url := c.mediaURL
	if url == "" {
		url = c.DeviceURL
	}
	var r struct {
		Body struct {
			Resp struct {
				URI string `xml:"MediaUri>Uri"`
			} `xml:"GetStreamUriResponse"`
		} `xml:"Body"`
	}
	body := `<trt:GetStreamUri><trt:StreamSetup><tt:Stream>RTP-Unicast</tt:Stream><tt:Transport><tt:Protocol>RTSP</tt:Protocol></tt:Transport></trt:StreamSetup><trt:ProfileToken>` + html.EscapeString(token) + `</trt:ProfileToken></trt:GetStreamUri>`
	if err := c.call(ctx, url, body, true, "", &r); err != nil {
		return "", err
	}
	u := r.Body.Resp.URI
	if i := strings.Index(u, "://"); i >= 0 {
		rest := u[i+3:]
		if j := strings.Index(rest, "/"); j >= 0 {
			return rest[j:], nil
		}
		return "/", nil
	}
	return u, nil
}

// MotionEvent is a normalised motion notification.
type MotionEvent struct {
	Time   time.Time `json:"time"`
	Topic  string    `json:"topic"`
	Active bool      `json:"active"`
}

// PullPoint is an active PullPoint subscription.
type PullPoint struct {
	c   *Client
	url string
}

// HasEvents reports whether GetCapabilities found an events service.
func (c *Client) HasEvents() bool { return c.eventsURL != "" }

// CreatePullPoint subscribes to events (requires GetCapabilities first).
// A subscription is transient device state, not configuration; it expires by itself.
func (c *Client) CreatePullPoint(ctx context.Context) (*PullPoint, error) {
	if c.eventsURL == "" {
		return nil, errors.New("onvif: no events service")
	}
	var r struct {
		Body struct {
			Resp struct {
				Ref struct {
					Addr string `xml:"Address"`
				} `xml:"SubscriptionReference"`
			} `xml:"CreatePullPointSubscriptionResponse"`
		} `xml:"Body"`
	}
	if err := c.call(ctx, c.eventsURL, `<tev:CreatePullPointSubscription><tev:InitialTerminationTime>PT120S</tev:InitialTerminationTime></tev:CreatePullPointSubscription>`, true, "", &r); err != nil {
		return nil, err
	}
	addr := c.fixXAddr(strings.TrimSpace(r.Body.Resp.Ref.Addr))
	if addr == "" {
		addr = c.eventsURL
	}
	return &PullPoint{c: c, url: addr}, nil
}

// Pull waits up to timeout for messages and returns motion events.
func (p *PullPoint) Pull(ctx context.Context, timeout time.Duration) ([]MotionEvent, error) {
	var r struct {
		Body struct {
			Resp struct {
				Msgs []struct {
					Topic   string `xml:"Topic"`
					Message struct {
						Msg struct {
							UtcTime string `xml:"UtcTime,attr"`
							Data    struct {
								Items []struct {
									Name  string `xml:"Name,attr"`
									Value string `xml:"Value,attr"`
								} `xml:"SimpleItem"`
							} `xml:"Data"`
						} `xml:"Message"`
					} `xml:"Message"`
				} `xml:"NotificationMessage"`
			} `xml:"PullMessagesResponse"`
		} `xml:"Body"`
	}
	to := fmt.Sprintf("PT%dS", int(timeout.Seconds()))
	act := `<wsa:Action>http://www.onvif.org/ver10/events/wsdl/PullPointSubscription/PullMessagesRequest</wsa:Action><wsa:To>` + html.EscapeString(p.url) + `</wsa:To>`
	if err := p.c.call(ctx, p.url, `<tev:PullMessages><tev:Timeout>`+to+`</tev:Timeout><tev:MessageLimit>32</tev:MessageLimit></tev:PullMessages>`, true, act, &r); err != nil {
		return nil, err
	}
	var out []MotionEvent
	for _, m := range r.Body.Resp.Msgs {
		topic := strings.TrimSpace(m.Topic)
		lt := strings.ToLower(topic)
		if !strings.Contains(lt, "motion") && !strings.Contains(lt, "celldetector") && !strings.Contains(lt, "motionalarm") {
			continue
		}
		active := false
		for _, it := range m.Message.Msg.Data.Items {
			n := strings.ToLower(it.Name)
			if n == "ismotion" || n == "state" || n == "motion" {
				active = strings.EqualFold(it.Value, "true") || it.Value == "1"
			}
		}
		t, err := time.Parse(time.RFC3339, m.Message.Msg.UtcTime)
		if err != nil {
			t = time.Now().UTC()
		}
		out = append(out, MotionEvent{Time: t, Topic: topic, Active: active})
	}
	return out, nil
}

// Renew extends the subscription.
func (p *PullPoint) Renew(ctx context.Context) error {
	act := `<wsa:Action>http://docs.oasis-open.org/wsn/bw-2/SubscriptionManager/RenewRequest</wsa:Action><wsa:To>` + html.EscapeString(p.url) + `</wsa:To>`
	return p.c.call(ctx, p.url, `<wsnt:Renew xmlns:wsnt="http://docs.oasis-open.org/wsn/b-2"><wsnt:TerminationTime>PT120S</wsnt:TerminationTime></wsnt:Renew>`, true, act, nil)
}

// Unsubscribe ends the subscription (best effort).
func (p *PullPoint) Unsubscribe(ctx context.Context) error {
	act := `<wsa:Action>http://docs.oasis-open.org/wsn/bw-2/SubscriptionManager/UnsubscribeRequest</wsa:Action><wsa:To>` + html.EscapeString(p.url) + `</wsa:To>`
	return p.c.call(ctx, p.url, `<wsnt:Unsubscribe xmlns:wsnt="http://docs.oasis-open.org/wsn/b-2"/>`, true, act, nil)
}
