// Command fakeonvif simulates the ONVIF device/media/events services of N synthetic cameras
// (one HTTP port per camera) for repeatable tests without real hardware. It verifies
// WS-UsernameToken digests, so invalid-credential handling can be tested too.
//
// Env: SIM_CAMERAS (18), SIM_BASE_PORT (2001), SIM_USER (simuser), SIM_PASSWORD_FILE,
//
//	SIM_RTSP_HOST (simulator-rtsp), SIM_RTSP_PORT (8554), SIM_MOTION_PERIOD (20s)
package main

import (
	"crypto/sha1" //nolint:gosec // required by the WS-UsernameToken digest profile
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	reUser    = regexp.MustCompile(`<[^>]*Username>([^<]*)<`)
	rePass    = regexp.MustCompile(`<[^>]*Password[^>]*>([^<]*)<`)
	reNonce   = regexp.MustCompile(`<[^>]*Nonce[^>]*>([^<]*)<`)
	reCreated = regexp.MustCompile(`<[^>]*Created>([^<]*)<`)
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func main() {
	n, _ := strconv.Atoi(env("SIM_CAMERAS", "18"))
	base, _ := strconv.Atoi(env("SIM_BASE_PORT", "2001"))
	user := env("SIM_USER", "simuser")
	pwb, err := os.ReadFile(env("SIM_PASSWORD_FILE", "/run/secrets/sim_camera_password"))
	if err != nil {
		log.Fatal("password file: ", err)
	}
	pass := strings.TrimSpace(string(pwb))
	rtspHost := env("SIM_RTSP_HOST", "simulator-rtsp")
	rtspPort := env("SIM_RTSP_PORT", "8554")
	period, _ := time.ParseDuration(env("SIM_MOTION_PERIOD", "20s"))
	var wg sync.WaitGroup
	for i := 1; i <= n; i++ {
		cam := fmt.Sprintf("sim%02d", i)
		port := base + i - 1
		h := &camera{name: cam, user: user, pass: pass, rtsp: fmt.Sprintf("rtsp://%s:%s/%s", rtspHost, rtspPort, cam), phase: time.Duration(i) * time.Second, period: period}
		wg.Add(1)
		go func() {
			defer wg.Done()
			srv := &http.Server{Addr: ":" + strconv.Itoa(port), Handler: h, ReadHeaderTimeout: 5 * time.Second}
			log.Printf("fake ONVIF %s on :%d", cam, port)
			log.Fatal(srv.ListenAndServe())
		}()
	}
	wg.Wait()
}

type camera struct {
	name, user, pass, rtsp string
	phase, period          time.Duration
}

func (c *camera) authOK(body string) bool {
	u := reUser.FindStringSubmatch(body)
	p := rePass.FindStringSubmatch(body)
	nn := reNonce.FindStringSubmatch(body)
	cr := reCreated.FindStringSubmatch(body)
	if u == nil || p == nil || nn == nil || cr == nil || u[1] != c.user {
		return false
	}
	nonce, err := base64.StdEncoding.DecodeString(nn[1])
	if err != nil {
		return false
	}
	h := sha1.New() //nolint:gosec
	h.Write(nonce)
	h.Write([]byte(cr[1]))
	h.Write([]byte(c.pass))
	want := base64.StdEncoding.EncodeToString(h.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(want), []byte(p[1])) == 1
}

func soap(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
	fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tds="http://www.onvif.org/ver10/device/wsdl" xmlns:trt="http://www.onvif.org/ver10/media/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema" xmlns:tev="http://www.onvif.org/ver10/events/wsdl" xmlns:wsnt="http://docs.oasis-open.org/wsn/b-2" xmlns:wsa="http://www.w3.org/2005/08/addressing"><s:Body>%s</s:Body></s:Envelope>`, body)
}

func (c *camera) motionActive(t time.Time) bool {
	if c.period <= 0 {
		return false
	}
	ph := (t.UnixNano() + c.phase.Nanoseconds()) % (2 * c.period.Nanoseconds())
	return ph < c.period.Nanoseconds()/2 // active ~25% of the time
}

func (c *camera) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	body := string(b)
	host := r.Host
	if strings.Contains(body, "GetSystemDateAndTime") {
		t := time.Now().UTC()
		soap(w, fmt.Sprintf(`<tds:GetSystemDateAndTimeResponse><tds:SystemDateAndTime><tt:DateTimeType>NTP</tt:DateTimeType><tt:UTCDateTime><tt:Time><tt:Hour>%d</tt:Hour><tt:Minute>%d</tt:Minute><tt:Second>%d</tt:Second></tt:Time><tt:Date><tt:Year>%d</tt:Year><tt:Month>%d</tt:Month><tt:Day>%d</tt:Day></tt:Date></tt:UTCDateTime></tds:SystemDateAndTime></tds:GetSystemDateAndTimeResponse>`,
			t.Hour(), t.Minute(), t.Second(), t.Year(), int(t.Month()), t.Day()))
		return
	}
	if !c.authOK(body) {
		w.Header().Set("Content-Type", "application/soap+xml")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>ter:NotAuthorized</s:Value></s:Subcode></s:Code><s:Reason><s:Text>Sender not authorized</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>`)
		return
	}
	switch {
	case strings.Contains(body, "GetDeviceInformation"):
		soap(w, `<tds:GetDeviceInformationResponse><tds:Manufacturer>Eclipse Simulator</tds:Manufacturer><tds:Model>SIM-CAM-1</tds:Model><tds:FirmwareVersion>sim-1.0</tds:FirmwareVersion><tds:SerialNumber>`+c.name+`</tds:SerialNumber><tds:HardwareId>sim</tds:HardwareId></tds:GetDeviceInformationResponse>`)
	case strings.Contains(body, "GetCapabilities"):
		x := "http://" + host + "/onvif/"
		soap(w, `<tds:GetCapabilitiesResponse><tds:Capabilities><tt:Events><tt:XAddr>`+x+`events</tt:XAddr><tt:WSPullPointSupport>true</tt:WSPullPointSupport></tt:Events><tt:Media><tt:XAddr>`+x+`media</tt:XAddr><tt:StreamingCapabilities><tt:RTP_RTSP_TCP>true</tt:RTP_RTSP_TCP></tt:StreamingCapabilities></tt:Media></tds:Capabilities></tds:GetCapabilitiesResponse>`)
	case strings.Contains(body, "GetProfiles"):
		prof := func(tok, name string, w, h, br int) string {
			return fmt.Sprintf(`<trt:Profiles token="%s"><tt:Name>%s</tt:Name><tt:VideoEncoderConfiguration><tt:Encoding>H264</tt:Encoding><tt:Resolution><tt:Width>%d</tt:Width><tt:Height>%d</tt:Height></tt:Resolution><tt:RateControl><tt:FrameRateLimit>25</tt:FrameRateLimit><tt:BitrateLimit>%d</tt:BitrateLimit></tt:RateControl><tt:H264><tt:GovLength>25</tt:GovLength><tt:H264Profile>Baseline</tt:H264Profile></tt:H264></tt:VideoEncoderConfiguration></trt:Profiles>`, tok, name, w, h, br)
		}
		soap(w, `<trt:GetProfilesResponse>`+prof("main", "mainStream", 1280, 720, 1500)+prof("sub", "minorStream", 640, 360, 400)+`</trt:GetProfilesResponse>`)
	case strings.Contains(body, "GetStreamUri"):
		path := "/stream1"
		if strings.Contains(body, ">sub<") {
			path = "/stream2"
		}
		soap(w, `<trt:GetStreamUriResponse><trt:MediaUri><tt:Uri>`+c.rtsp+path+`</tt:Uri></trt:MediaUri></trt:GetStreamUriResponse>`)
	case strings.Contains(body, "CreatePullPointSubscription"):
		soap(w, `<tev:CreatePullPointSubscriptionResponse><tev:SubscriptionReference><wsa:Address>http://`+host+`/onvif/subscription</wsa:Address></tev:SubscriptionReference></tev:CreatePullPointSubscriptionResponse>`)
	case strings.Contains(body, "PullMessages"):
		time.Sleep(2 * time.Second)
		now := time.Now().UTC()
		v := "false"
		if c.motionActive(now) {
			v = "true"
		}
		soap(w, `<tev:PullMessagesResponse><tev:CurrentTime>`+now.Format(time.RFC3339)+`</tev:CurrentTime><wsnt:NotificationMessage><wsnt:Topic>tns1:RuleEngine/CellMotionDetector/Motion</wsnt:Topic><wsnt:Message><tt:Message UtcTime="`+now.Format(time.RFC3339)+`"><tt:Data><tt:SimpleItem Name="IsMotion" Value="`+v+`"/></tt:Data></tt:Message></wsnt:Message></wsnt:NotificationMessage></tev:PullMessagesResponse>`)
	case strings.Contains(body, "Renew"), strings.Contains(body, "Unsubscribe"):
		soap(w, `<wsnt:RenewResponse/>`)
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}
