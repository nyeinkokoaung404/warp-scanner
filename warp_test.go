package main

import (
	"encoding/base64"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func testPrivateKey(t *testing.T) string {
	t.Helper()
	_, privateKey, err := GenerateWireGuardKeyPair()
	if err != nil {
		t.Fatalf("GenerateWireGuardKeyPair: %v", err)
	}
	return privateKey
}

func TestReservedFromClientID(t *testing.T) {
	clientID := base64.StdEncoding.EncodeToString([]byte{10, 20, 30, 40, 50})
	reserved, err := reservedFromClientID(clientID)
	if err != nil {
		t.Fatalf("reservedFromClientID: %v", err)
	}
	if len(reserved) != 3 || reserved[0] != 10 || reserved[1] != 20 || reserved[2] != 30 {
		t.Errorf("expected [10 20 30], got %v", reserved)
	}
}

func TestParamsFromRegistration(t *testing.T) {
	privateKey := testPrivateKey(t)
	clientID := base64.StdEncoding.EncodeToString([]byte{1, 2, 3})
	body := []byte(`{"id":"abc","token":"tok","config":{"interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110:1234::1"}},"client_id":"` + clientID + `","peers":[{"public_key":"` + warpPeerPublicKey + `"}]}}`)
	params, id, token, err := paramsFromRegistration(body, privateKey)
	if err != nil {
		t.Fatalf("paramsFromRegistration: %v", err)
	}
	if id != "abc" || token != "tok" {
		t.Errorf("unexpected id/token %q %q", id, token)
	}
	if params.IPv4 != "172.16.0.2" || params.IPv6 != "2606:4700:110:1234::1" {
		t.Errorf("unexpected addresses %q %q", params.IPv4, params.IPv6)
	}
	if len(params.Reserved) != 3 || params.Reserved[0] != 1 || params.Reserved[2] != 3 {
		t.Errorf("unexpected reserved %v", params.Reserved)
	}
	if params.PrivateKey != privateKey || params.PublicKey != warpPeerPublicKey {
		t.Errorf("unexpected keys")
	}
}

func TestParamsFromRegistrationFlat(t *testing.T) {
	params, id, token, err := paramsFromRegistration([]byte(`{"id":"xyz","token":"secret"}`), testPrivateKey(t))
	if err != nil {
		t.Fatalf("paramsFromRegistration: %v", err)
	}
	if params.PrivateKey != "" || id != "xyz" || token != "secret" {
		t.Errorf("expected flat response marker, got %+v %q %q", params, id, token)
	}
}

func TestSavedAccountRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "warp-account.json")
	params := WarpParams{
		IPv4:       "172.16.0.2",
		IPv6:       "2606:4700:110:abcd::2",
		Reserved:   []int{7, 8, 9},
		PublicKey:  warpPeerPublicKey,
		PrivateKey: testPrivateKey(t),
	}
	if err := saveAccount(path, params); err != nil {
		t.Fatalf("saveAccount: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("expected 0600 permissions, got %v", info.Mode().Perm())
	}
	loaded, err := loadSavedAccount(path)
	if err != nil {
		t.Fatalf("loadSavedAccount: %v", err)
	}
	if loaded.PrivateKey != params.PrivateKey || loaded.IPv6 != params.IPv6 || loaded.Reserved[1] != 8 {
		t.Errorf("round trip mismatch: %+v", loaded)
	}
}

func TestParseWarpConfigFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "warp.conf")
	privateKey := testPrivateKey(t)
	content := "[Interface]\nPrivateKey = " + privateKey + "\nAddress = 172.16.0.2/32, 2606:4700:110:9999::3/128\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = " + warpPeerPublicKey + "\nReserved = 11, 22, 33\nEndpoint = 188.114.99.181:500\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	params, err := parseWarpConfigFile(path)
	if err != nil {
		t.Fatalf("parseWarpConfigFile: %v", err)
	}
	if params.IPv4 != "172.16.0.2" || params.IPv6 != "2606:4700:110:9999::3" {
		t.Errorf("unexpected addresses %q %q", params.IPv4, params.IPv6)
	}
	if len(params.Reserved) != 3 || params.Reserved[0] != 11 || params.Reserved[2] != 33 {
		t.Errorf("unexpected reserved %v", params.Reserved)
	}
	addresses := tunnelAddresses(params)
	if len(addresses) != 2 || addresses[0] != "172.16.0.2/32" || addresses[1] != "2606:4700:110:9999::3/128" {
		t.Errorf("unexpected tunnel addresses %v", addresses)
	}
}

func TestParamsFromEnv(t *testing.T) {
	privateKey := testPrivateKey(t)
	t.Setenv("WARP_PRIVATE_KEY", privateKey)
	t.Setenv("WARP_RESERVED", "4,5,6")
	t.Setenv("WARP_IPV6", "2606:4700:110:1111::4/128")
	params, present, err := paramsFromEnv()
	if err != nil || !present {
		t.Fatalf("paramsFromEnv present=%v err=%v", present, err)
	}
	if params.Reserved[0] != 4 || params.IPv6 != "2606:4700:110:1111::4" || params.IPv4 != warpClientAddress {
		t.Errorf("unexpected params %+v", params)
	}
}

func TestTestTargetURLForIP(t *testing.T) {
	if got := testTargetURLForIP(net.ParseIP("142.250.1.1")); got != "http://142.250.1.1:80/generate_204" {
		t.Errorf("unexpected IPv4 URL %q", got)
	}
	if got := testTargetURLForIP(net.ParseIP("2606:4700:110::1")); got != "http://[2606:4700:110::1]:80/generate_204" {
		t.Errorf("unexpected IPv6 URL %q", got)
	}
}

func TestGenerateWireGuardKeyPairDistinct(t *testing.T) {
	pub1, priv1, err := GenerateWireGuardKeyPair()
	if err != nil {
		t.Fatalf("GenerateWireGuardKeyPair returned error: %v", err)
	}
	pub2, priv2, err := GenerateWireGuardKeyPair()
	if err != nil {
		t.Fatalf("GenerateWireGuardKeyPair returned error: %v", err)
	}
	if priv1 == priv2 || pub1 == pub2 {
		t.Error("two generated keypairs must differ")
	}
	if _, err := base64.StdEncoding.DecodeString(pub1); err != nil {
		t.Errorf("public key is not valid base64: %v", err)
	}
}
