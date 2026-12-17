package enrollment

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const codeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// GenerateCode creates a single-use enrollment code with prefix PNS-R or PNS-C.
func GenerateCode(nodeType string) (string, error) {
	prefix := "PNS-C"
	if nodeType == "relay" {
		prefix = "PNS-R"
	} else if nodeType != "client" {
		return "", errors.New("nodeType must be relay or client")
	}

	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	var body strings.Builder
	for _, b := range buf {
		body.WriteByte(codeAlphabet[int(b)%len(codeAlphabet)])
	}
	return fmt.Sprintf("%s-%s", prefix, body.String()), nil
}

// GenerateMachineToken issues a cryptographically random permanent bearer token and its SHA-256 digest.
func GenerateMachineToken() (plaintext string, sha256Hex string, err error) {
	buf := make([]byte, 24)
	if _, err = rand.Read(buf); err != nil {
		return "", "", err
	}
	plaintext = "pns_tok_" + hex.EncodeToString(buf)
	sum := sha256.Sum256([]byte(plaintext))
	sha256Hex = hex.EncodeToString(sum[:])
	return plaintext, sha256Hex, nil
}

type ClientEnrollRequest struct {
	Code        string `json:"code"`
	Name        string `json:"name"`
	Hostname    string `json:"hostname"`
	OSInfo      string `json:"os_info"`
	Arch        string `json:"arch"`
	WGPublicKey string `json:"wg_public_key"`
}

type ClientEnrollResponse struct {
	ClientID     string `json:"client_id"`
	MachineToken string `json:"machine_token"`
	TunnelIP     string `json:"tunnel_ip"`
	KeepaliveSec int    `json:"keepalive_sec"`
	Relay        struct {
		ID           string `json:"id"`
		Name         string `json:"name"`
		Endpoint     string `json:"endpoint"`
		WGPublicKey  string `json:"wg_public_key"`
		TunnelSubnet string `json:"tunnel_subnet"`
	} `json:"relay"`
}

type RelayEnrollRequest struct {
	Code        string `json:"code"`
	Name        string `json:"name"`
	Location    string `json:"location"`
	PrimaryIP   string `json:"primary_ip"`
	WGPublicKey string `json:"wg_public_key"`
	WGPort      int    `json:"wg_port"`
}

type RelayEnrollResponse struct {
	RelayID      string `json:"relay_id"`
	MachineToken string `json:"machine_token"`
	TunnelSubnet string `json:"tunnel_subnet"`
	WGPort       int    `json:"wg_port"`
}

func NewStrictHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
		},
	}
}

func EnrollClient(ctx context.Context, controllerURL string, reqBody ClientEnrollRequest) (*ClientEnrollResponse, error) {
	return postJSON[ClientEnrollRequest, ClientEnrollResponse](ctx, strings.TrimRight(controllerURL, "/")+"/api/v1/enroll/client", reqBody)
}

func EnrollRelay(ctx context.Context, controllerURL string, reqBody RelayEnrollRequest) (*RelayEnrollResponse, error) {
	return postJSON[RelayEnrollRequest, RelayEnrollResponse](ctx, strings.TrimRight(controllerURL, "/")+"/api/v1/enroll/relay", reqBody)
}

func postJSON[Req any, Resp any](ctx context.Context, url string, body Req) (*Resp, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := NewStrictHTTPClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respRaw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("controller rejected enrollment (%d): %s", resp.StatusCode, strings.TrimSpace(string(respRaw)))
	}
	var out Resp
	if err := json.Unmarshal(respRaw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
