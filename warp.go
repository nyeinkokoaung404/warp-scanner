package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
)

const (
	warpPeerPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
	warpClientAddress = "172.16.0.2"
	warpAPIHost       = "api.cloudflareclient.com"
	accountFileName   = "warp-account.json"
)

var (
	warpConfigFile      string
	forceRegister       bool
	accountFileOverride string
)

type KeyPair struct {
	PrivateKey string
	PublicKey  string
}

type WarpParams struct {
	IPv4       string
	IPv6       string
	Reserved   []int
	PublicKey  string
	PrivateKey string
}

type savedAccount struct {
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
	Reserved   []int  `json:"reserved"`
	IPv4       string `json:"ipv4"`
	IPv6       string `json:"ipv6"`
	CreatedAt  string `json:"created_at,omitempty"`
}

type registrationResponse struct {
	ID     string `json:"id"`
	Token  string `json:"token"`
	Config *struct {
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
		ClientID string `json:"client_id"`
		Peers    []struct {
			PublicKey string `json:"public_key"`
		} `json:"peers"`
	} `json:"config"`
}

func GenerateWireGuardKeyPair() (publicKey, privateKey string, err error) {
	privateKeyBytes := make([]byte, curve25519.ScalarSize)
	if _, err = rand.Read(privateKeyBytes); err != nil {
		return "", "", fmt.Errorf("error generating wireguard private key: %w", err)
	}
	privateKeyBytes[0] &= 248
	privateKeyBytes[31] &= 127
	privateKeyBytes[31] |= 64
	var publicKeyBytes [32]byte
	curve25519.ScalarBaseMult(&publicKeyBytes, (*[32]byte)(privateKeyBytes))
	publicKey = base64.StdEncoding.EncodeToString(publicKeyBytes[:])
	privateKey = base64.StdEncoding.EncodeToString(privateKeyBytes)
	return publicKey, privateKey, nil
}

func reservedFromClientID(clientID string) ([]int, error) {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(clientID))
	if err != nil {
		return nil, fmt.Errorf("error decoding client_id: %w", err)
	}
	if len(decoded) < 3 {
		return nil, fmt.Errorf("client_id too short: %d bytes", len(decoded))
	}
	return []int{int(decoded[0]), int(decoded[1]), int(decoded[2])}, nil
}

func parseReserved(value string) ([]int, error) {
	parts := strings.Split(strings.TrimSpace(value), ",")
	if len(parts) != 3 {
		return nil, fmt.Errorf("reserved must have 3 values, got %q", value)
	}
	reserved := make([]int, 3)
	for i, part := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || n < 0 || n > 255 {
			return nil, fmt.Errorf("invalid reserved value %q", part)
		}
		reserved[i] = n
	}
	return reserved, nil
}

func stripCIDR(value string) string {
	value = strings.TrimSpace(value)
	if idx := strings.Index(value, "/"); idx >= 0 {
		return value[:idx]
	}
	return value
}

func validateWarpParams(params WarpParams) error {
	for name, key := range map[string]string{"private key": params.PrivateKey, "peer public key": params.PublicKey} {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(key))
		if err != nil || len(raw) != 32 {
			return fmt.Errorf("invalid %s", name)
		}
	}
	if len(params.Reserved) != 3 {
		return fmt.Errorf("reserved must have 3 values, got %v", params.Reserved)
	}
	for _, n := range params.Reserved {
		if n < 0 || n > 255 {
			return fmt.Errorf("invalid reserved value %d", n)
		}
	}
	if params.IPv4 != "" {
		if ip := net.ParseIP(stripCIDR(params.IPv4)); ip == nil || ip.To4() == nil {
			return fmt.Errorf("invalid tunnel IPv4 address %q", params.IPv4)
		}
	}
	if params.IPv6 != "" {
		if ip := net.ParseIP(stripCIDR(params.IPv6)); ip == nil || ip.To4() != nil {
			return fmt.Errorf("invalid tunnel IPv6 address %q", params.IPv6)
		}
	}
	if params.IPv4 == "" && params.IPv6 == "" {
		return fmt.Errorf("no tunnel address")
	}
	return nil
}

func paramsFromRegistration(body []byte, privateKey string) (WarpParams, string, string, error) {
	var result registrationResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return WarpParams{}, "", "", fmt.Errorf("failed to parse API response: %w", err)
	}
	if result.Config == nil {
		if result.ID != "" && result.Token != "" {
			return WarpParams{}, result.ID, result.Token, nil
		}
		return WarpParams{}, "", "", fmt.Errorf("API response has no config")
	}
	if len(result.Config.Peers) == 0 || result.Config.Peers[0].PublicKey == "" {
		return WarpParams{}, "", "", fmt.Errorf("API response has no peer public key")
	}
	reserved, err := reservedFromClientID(result.Config.ClientID)
	if err != nil {
		return WarpParams{}, "", "", err
	}
	params := WarpParams{
		IPv4:       stripCIDR(result.Config.Interface.Addresses.V4),
		IPv6:       stripCIDR(result.Config.Interface.Addresses.V6),
		Reserved:   reserved,
		PublicKey:  result.Config.Peers[0].PublicKey,
		PrivateKey: privateKey,
	}
	if params.IPv4 == "" {
		params.IPv4 = warpClientAddress
	}
	if err := validateWarpParams(params); err != nil {
		return WarpParams{}, "", "", err
	}
	return params, result.ID, result.Token, nil
}

func dohLookup(host string) []net.IP {
	var ips []net.IP
	client := &http.Client{Timeout: 5 * time.Second}
	for _, server := range []string{"1.1.1.1", "8.8.8.8"} {
		for _, recordType := range []string{"A", "AAAA"} {
			url := fmt.Sprintf("https://%s/dns-query?name=%s&type=%s", server, host, recordType)
			req, err := http.NewRequest("GET", url, nil)
			if err != nil {
				continue
			}
			req.Header.Set("Accept", "application/dns-json")
			resp, err := client.Do(req)
			if err != nil {
				continue
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			var answer struct {
				Answer []struct {
					Type int    `json:"type"`
					Data string `json:"data"`
				} `json:"Answer"`
			}
			if json.Unmarshal(body, &answer) != nil {
				continue
			}
			for _, record := range answer.Answer {
				if record.Type == 1 || record.Type == 28 {
					if ip := net.ParseIP(record.Data); ip != nil {
						ips = append(ips, ip)
					}
				}
			}
		}
		if len(ips) > 0 {
			break
		}
	}
	return ips
}

func plainDNSLookup(host string) []net.IP {
	var ips []net.IP
	for _, server := range []string{"8.8.8.8:53", "1.1.1.1:53", "9.9.9.9:53"} {
		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				dialer := net.Dialer{Timeout: 3 * time.Second}
				return dialer.DialContext(ctx, "udp", server)
			},
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		found, err := resolver.LookupIP(ctx, "ip", host)
		cancel()
		if err == nil && len(found) > 0 {
			ips = append(ips, found...)
			break
		}
	}
	return ips
}

func resolveCandidates(host string) []net.IP {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}
	}
	seen := make(map[string]bool)
	var v4, v6 []net.IP
	add := func(found []net.IP) {
		for _, ip := range found {
			key := ip.String()
			if seen[key] {
				continue
			}
			seen[key] = true
			if ip.To4() != nil {
				v4 = append(v4, ip)
			} else {
				v6 = append(v6, ip)
			}
		}
	}
	add(dohLookup(host))
	add(plainDNSLookup(host))
	if len(v4)+len(v6) == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		found, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
		cancel()
		if err == nil {
			add(found)
		}
	}
	return append(v4, v6...)
}

func registrationHTTPClient() *http.Client {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			candidates := resolveCandidates(host)
			if len(candidates) == 0 {
				return nil, fmt.Errorf("could not resolve %s", host)
			}
			var lastErr error
			for _, ip := range candidates {
				dialer := net.Dialer{Timeout: 6 * time.Second}
				conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
	}
	return &http.Client{Transport: transport, Timeout: 20 * time.Second}
}

type registrationAttempt struct {
	version   string
	userAgent string
	cfVersion string
}

func doRegistrationRequest(client *http.Client, attempt registrationAttempt, method, url string, payload []byte, token string) ([]byte, error) {
	var reader io.Reader
	if payload != nil {
		reader = bytes.NewBuffer(payload)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", attempt.userAgent)
	req.Header.Set("Content-Type", "application/json")
	if attempt.cfVersion != "" {
		req.Header.Set("CF-Client-Version", attempt.cfVersion)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		snippet := strings.TrimSpace(string(body))
		if len(snippet) > 200 {
			snippet = snippet[:200]
		}
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, snippet)
	}
	return body, nil
}

func registerWarpAccount() (WarpParams, error) {
	attempts := []registrationAttempt{
		{version: "v0a4005", userAgent: "insomnia/8.6.1"},
		{version: "v0a2158", userAgent: "okhttp/3.12.1", cfVersion: "a-6.10-2158"},
		{version: "v0a5641", userAgent: "okhttp/3.12.1"},
	}
	client := registrationHTTPClient()
	var errors []string
	for _, attempt := range attempts {
		publicKey, privateKey, err := GenerateWireGuardKeyPair()
		if err != nil {
			return WarpParams{}, err
		}
		payload, err := json.Marshal(map[string]interface{}{
			"install_id":   "",
			"fcm_token":    "",
			"tos":          time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
			"type":         "Android",
			"model":        "PC",
			"locale":       "en_US",
			"warp_enabled": true,
			"key":          publicKey,
		})
		if err != nil {
			return WarpParams{}, err
		}
		base := "https://" + warpAPIHost + "/" + attempt.version + "/reg"
		body, err := doRegistrationRequest(client, attempt, "POST", base, payload, "")
		if err != nil {
			errors = append(errors, attempt.version+": "+err.Error())
			continue
		}
		params, id, token, err := paramsFromRegistration(body, privateKey)
		if err != nil {
			errors = append(errors, attempt.version+": "+err.Error())
			continue
		}
		if params.PrivateKey == "" {
			enablePayload, _ := json.Marshal(map[string]interface{}{"warp_enabled": true})
			if _, err := doRegistrationRequest(client, attempt, "PATCH", base+"/"+id, enablePayload, token); err != nil {
				errors = append(errors, attempt.version+" enable: "+err.Error())
				continue
			}
			body, err = doRegistrationRequest(client, attempt, "GET", base+"/"+id, nil, token)
			if err != nil {
				errors = append(errors, attempt.version+" fetch: "+err.Error())
				continue
			}
			params, _, _, err = paramsFromRegistration(body, privateKey)
			if err != nil || params.PrivateKey == "" {
				errors = append(errors, attempt.version+": config still missing after enable")
				continue
			}
		}
		return params, nil
	}
	return WarpParams{}, fmt.Errorf("error registering warp account (%s)", strings.Join(errors, "; "))
}

func accountFilePath() string {
	if accountFileOverride != "" {
		return accountFileOverride
	}
	if value := os.Getenv("WARP_SCANNER_ACCOUNT_FILE"); value != "" {
		return value
	}
	return accountFileName
}

func loadSavedAccount(path string) (WarpParams, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return WarpParams{}, err
	}
	var saved savedAccount
	if err := json.Unmarshal(data, &saved); err != nil {
		return WarpParams{}, err
	}
	params := WarpParams{
		IPv4:       stripCIDR(saved.IPv4),
		IPv6:       stripCIDR(saved.IPv6),
		Reserved:   saved.Reserved,
		PublicKey:  saved.PublicKey,
		PrivateKey: saved.PrivateKey,
	}
	if params.PublicKey == "" {
		params.PublicKey = warpPeerPublicKey
	}
	if params.IPv4 == "" {
		params.IPv4 = warpClientAddress
	}
	if err := validateWarpParams(params); err != nil {
		return WarpParams{}, err
	}
	return params, nil
}

func saveAccount(path string, params WarpParams) error {
	saved := savedAccount{
		PrivateKey: params.PrivateKey,
		PublicKey:  params.PublicKey,
		Reserved:   params.Reserved,
		IPv4:       stripCIDR(params.IPv4),
		IPv6:       stripCIDR(params.IPv6),
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	data, err := json.MarshalIndent(saved, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, append(data, '\n'), 0600); err != nil {
		return err
	}
	return os.Chmod(path, 0600)
}

func paramsFromEnv() (WarpParams, bool, error) {
	privateKey := strings.TrimSpace(os.Getenv("WARP_PRIVATE_KEY"))
	if privateKey == "" {
		return WarpParams{}, false, nil
	}
	params := WarpParams{
		IPv4:       stripCIDR(os.Getenv("WARP_IPV4")),
		IPv6:       stripCIDR(os.Getenv("WARP_IPV6")),
		Reserved:   []int{0, 0, 0},
		PublicKey:  strings.TrimSpace(os.Getenv("WARP_PEER_PUBLIC_KEY")),
		PrivateKey: privateKey,
	}
	if params.IPv4 == "" {
		params.IPv4 = warpClientAddress
	}
	if params.PublicKey == "" {
		params.PublicKey = warpPeerPublicKey
	}
	if value := os.Getenv("WARP_RESERVED"); value != "" {
		reserved, err := parseReserved(value)
		if err != nil {
			return WarpParams{}, true, err
		}
		params.Reserved = reserved
	}
	if value := os.Getenv("WARP_CLIENT_ID"); value != "" {
		reserved, err := reservedFromClientID(value)
		if err != nil {
			return WarpParams{}, true, err
		}
		params.Reserved = reserved
	}
	return params, true, validateWarpParams(params)
}

func parseWarpConfigFile(path string) (WarpParams, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return WarpParams{}, err
	}
	if strings.HasPrefix(strings.TrimSpace(string(data)), "{") {
		return loadSavedAccount(path)
	}
	params := WarpParams{Reserved: []int{0, 0, 0}, PublicKey: warpPeerPublicKey}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		switch key {
		case "privatekey", "private_key":
			params.PrivateKey = value
		case "publickey", "public_key":
			params.PublicKey = value
		case "reserved":
			reserved, err := parseReserved(value)
			if err != nil {
				return WarpParams{}, err
			}
			params.Reserved = reserved
		case "client_id", "clientid":
			reserved, err := reservedFromClientID(value)
			if err != nil {
				return WarpParams{}, err
			}
			params.Reserved = reserved
		case "address", "addresses":
			for _, part := range strings.Split(value, ",") {
				address := stripCIDR(part)
				if ip := net.ParseIP(address); ip != nil {
					if ip.To4() != nil {
						params.IPv4 = address
					} else {
						params.IPv6 = address
					}
				}
			}
		}
	}
	if params.IPv4 == "" {
		params.IPv4 = warpClientAddress
	}
	if err := validateWarpParams(params); err != nil {
		return WarpParams{}, fmt.Errorf("invalid warp config %s: %w", path, err)
	}
	return params, nil
}

func getWarpParams() (WarpParams, error) {
	if warpConfigFile != "" {
		params, err := parseWarpConfigFile(warpConfigFile)
		if err != nil {
			return WarpParams{}, err
		}
		successMessage("Using imported WARP config: " + warpConfigFile)
		return params, nil
	}
	if params, present, err := paramsFromEnv(); present {
		if err != nil {
			return WarpParams{}, err
		}
		successMessage("Using WARP account from environment variables.")
		return params, nil
	}
	path := accountFilePath()
	if !forceRegister {
		if params, err := loadSavedAccount(path); err == nil {
			successMessage("Using saved WARP account: " + path)
			return params, nil
		}
	}
	params, err := registerWarpAccount()
	if err != nil {
		return WarpParams{}, fmt.Errorf("%w\nRegistration is required: Cloudflare ignores handshakes from unregistered keys. If %s is blocked on this network, register once on another network/VPN (the account is cached in %s and reused), or import a working config with --warp-config <file>", err, warpAPIHost, path)
	}
	successMessage("Registered a new WARP account.")
	if err := saveAccount(path, params); err != nil {
		failMessage("Could not save WARP account to " + path + ": " + err.Error())
	} else {
		successMessage("Saved WARP account to " + path + " (keep it private, it is reused for later scans).")
	}
	return params, nil
}
