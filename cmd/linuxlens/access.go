package main

import (
	"fmt"
	"net"
	"strings"
)

func isNonLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return true
	}
	if strings.EqualFold(host, "localhost") {
		return false
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip == nil || !ip.IsLoopback()
}

func validateExposure(addr string, allowList, authConfigured, insecurePublic bool) error {
	if isNonLoopbackListen(addr) && !allowList && !authConfigured && !insecurePublic {
		return fmt.Errorf("refusing non-loopback listener %q with no LINUXLENS_ALLOW or sign-in; set an allow list, configure authentication, or explicitly set LINUXLENS_INSECURE_PUBLIC=true", addr)
	}
	return nil
}
