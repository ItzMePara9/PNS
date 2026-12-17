package wireguard

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type KeyPair struct {
	PrivateKey string
	PublicKey  string
}

type PeerConfig struct {
	PublicKey           string
	AllowedIPs          string
	Endpoint            string
	PersistentKeepalive int
}

// GenerateKeyPair generates a WireGuard-compatible Curve25519 keypair using crypto/ecdh.
func GenerateKeyPair() (*KeyPair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &KeyPair{
		PrivateKey: base64.StdEncoding.EncodeToString(priv.Bytes()),
		PublicKey:  base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
	}, nil
}

// LoadOrCreateKeyPair persists the private key with strict 0600 permissions inside /etc/pns.
func LoadOrCreateKeyPair(keyDir string) (*KeyPair, error) {
	if err := os.MkdirAll(keyDir, 0700); err != nil {
		return nil, err
	}
	privPath := filepath.Join(keyDir, "wg_private.key")
	pubPath := filepath.Join(keyDir, "wg_public.key")

	privRaw, errPriv := os.ReadFile(privPath)
	pubRaw, errPub := os.ReadFile(pubPath)
	if errPriv == nil && errPub == nil {
		return &KeyPair{
			PrivateKey: strings.TrimSpace(string(privRaw)),
			PublicKey:  strings.TrimSpace(string(pubRaw)),
		}, nil
	}

	kp, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(privPath, []byte(kp.PrivateKey+"\n"), 0600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(pubPath, []byte(kp.PublicKey+"\n"), 0644); err != nil {
		return nil, err
	}
	return kp, nil
}

// WriteInterfaceConfig renders a wg-quick / wg syncconf compatible configuration file.
func WriteInterfaceConfig(confPath, privateKey, addressCIDR string, listenPort int, peers []PeerConfig) error {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString(fmt.Sprintf("PrivateKey = %s\n", strings.TrimSpace(privateKey)))
	if addressCIDR != "" {
		b.WriteString(fmt.Sprintf("Address = %s\n", addressCIDR))
	}
	if listenPort > 0 {
		b.WriteString(fmt.Sprintf("ListenPort = %d\n", listenPort))
	}

	for _, p := range peers {
		b.WriteString("\n[Peer]\n")
		b.WriteString(fmt.Sprintf("PublicKey = %s\n", strings.TrimSpace(p.PublicKey)))
		b.WriteString(fmt.Sprintf("AllowedIPs = %s\n", strings.TrimSpace(p.AllowedIPs)))
		if p.Endpoint != "" {
			b.WriteString(fmt.Sprintf("Endpoint = %s\n", strings.TrimSpace(p.Endpoint)))
		}
		if p.PersistentKeepalive > 0 {
			b.WriteString(fmt.Sprintf("PersistentKeepalive = %d\n", p.PersistentKeepalive))
		}
	}

	if err := os.MkdirAll(filepath.Dir(confPath), 0700); err != nil {
		return err
	}
	return os.WriteFile(confPath, []byte(b.String()), 0600)
}

// EnsureInterfaceUp reconciles the WireGuard kernel interface without disrupting active peers.
func EnsureInterfaceUp(iface, confPath, addressCIDR string) error {
	// Check if interface exists via `ip link show dev <iface>`
	check := exec.Command("ip", "link", "show", "dev", iface)
	if err := check.Run(); err != nil {
		if out, err := exec.Command("ip", "link", "add", "dev", iface, "type", "wireguard").CombinedOutput(); err != nil {
			return fmt.Errorf("create wireguard link %s: %w (%s)", iface, err, strings.TrimSpace(string(out)))
		}
		if addressCIDR != "" {
			_ = exec.Command("ip", "address", "replace", addressCIDR, "dev", iface).Run()
		}
		if out, err := exec.Command("ip", "link", "set", "up", "dev", iface).CombinedOutput(); err != nil {
			return fmt.Errorf("bring up %s: %w (%s)", iface, err, strings.TrimSpace(string(out)))
		}
	}

	// Strip Address= when feeding wg syncconf (wg syncconf expects pure wg(8) INI)
	raw, err := os.ReadFile(confPath)
	if err != nil {
		return err
	}
	var filtered []string
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "Address =") {
			continue
		}
		filtered = append(filtered, line)
	}
	tmpFile := confPath + ".wg"
	if err := os.WriteFile(tmpFile, []byte(strings.Join(filtered, "\n")), 0600); err != nil {
		return err
	}
	defer os.Remove(tmpFile)

	if out, err := exec.Command("wg", "syncconf", iface, tmpFile).CombinedOutput(); err != nil {
		return fmt.Errorf("wg syncconf %s: %w (%s)", iface, err, strings.TrimSpace(string(out)))
	}
	return nil
}
