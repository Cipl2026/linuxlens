package main

import "testing"

func TestValidateExposure(t *testing.T) {
	cases := []struct {
		name, addr                       string
		allow, auth, insecure, wantError bool
	}{
		{"loopback default", "127.0.0.1:9070", false, false, false, false},
		{"ipv6 loopback", "[::1]:9070", false, false, false, false},
		{"public blocked", "0.0.0.0:9070", false, false, false, true},
		{"tailscale requires protection", "100.98.165.19:9070", false, false, false, true},
		{"allow list", "0.0.0.0:9070", true, false, false, false},
		{"authentication", "100.98.165.19:9070", false, true, false, false},
		{"explicit unsafe override", "0.0.0.0:9070", false, false, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateExposure(tc.addr, tc.allow, tc.auth, tc.insecure)
			if (err != nil) != tc.wantError {
				t.Fatalf("error = %v, wantError %v", err, tc.wantError)
			}
		})
	}
}
