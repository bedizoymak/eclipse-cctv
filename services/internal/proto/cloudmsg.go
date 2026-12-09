package proto

// ICEServer mirrors RTCIceServer.
type ICEServer struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username,omitempty"`
	Credential string   `json:"credential,omitempty"`
}

// CloudMsg is the frame format on the gateway ⇄ cloud WebSocket.
//
// cloud→gw: challenge{nonce} | auth.ok{account} | auth.err{error} | req{id,kind,device,env,ice} | device.suspend{device}
// gw→cloud: auth{gateway_id,spki,ts,sig,enroll_token?} | res{id,env|error} | hb{stats}
type CloudMsg struct {
	T           string         `json:"t"`
	ID          string         `json:"id,omitempty"`
	Nonce       string         `json:"nonce,omitempty"`
	GatewayID   string         `json:"gateway_id,omitempty"`
	SPKI        string         `json:"spki,omitempty"`
	TS          int64          `json:"ts,omitempty"`
	Sig         string         `json:"sig,omitempty"`
	EnrollToken string         `json:"enroll_token,omitempty"`
	Version     string         `json:"version,omitempty"`
	Kind        string         `json:"kind,omitempty"` // signal | pair | close
	Device      string         `json:"device,omitempty"`
	Env         *Envelope      `json:"env,omitempty"`
	ICE         []ICEServer    `json:"ice,omitempty"`
	Error       string         `json:"error,omitempty"`
	Account     string         `json:"account,omitempty"`
	Stats       map[string]any `json:"stats,omitempty"`
}

// GatewayAuthMessage is the byte string a gateway signs to authenticate to the cloud.
func GatewayAuthMessage(nonce, gatewayID string, ts int64) []byte {
	return []byte("eclipse-gw-auth-v1\n" + nonce + "\n" + gatewayID + "\n" + itoa(ts))
}

// DeviceAuthMessage is the byte string a linked device signs to log in to the cloud.
func DeviceAuthMessage(nonce, deviceID string, ts int64) []byte {
	return []byte("eclipse-dev-auth-v1\n" + nonce + "\n" + deviceID + "\n" + itoa(ts))
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [24]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
