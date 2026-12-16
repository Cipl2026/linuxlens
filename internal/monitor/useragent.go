package monitor

import "strings"

var automatedMarkers = []string{
	"bot", "crawl", "spider", "slurp", "facebookexternalhit", "headless", "curl/", "wget/", "python-requests",
	"python-urllib", "go-http-client", "okhttp", "java/", "libwww", "httpclient", "axios/", "node-fetch",
	"scanner", "zgrab", "masscan", "nmap", "nuclei", "monitor", "uptime", "pingdom", "statuscake", "censys",
}

// IsAutomated reports whether a User-Agent looks like a bot, crawler,
// monitoring service or script rather than a person's browser. It is a
// heuristic: some bots send browser User-Agents.
func IsAutomated(ua string) bool {
	if strings.TrimSpace(ua) == "" || ua == "-" {
		return true
	}
	lower := strings.ToLower(ua)
	for _, m := range automatedMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

// ClientDetails gives an approximate browser and device from a User-Agent.
func ClientDetails(ua string) (browser, device string) {
	lower := strings.ToLower(ua)
	switch {
	case strings.Contains(lower, "curl/"):
		browser = "curl"
	case strings.Contains(lower, "wget/"):
		browser = "wget"
	case IsAutomated(ua):
		browser = "Bot / script"
	case strings.Contains(lower, "edg/"):
		browser = "Edge"
	case strings.Contains(lower, "opr/") || strings.Contains(lower, "opera"):
		browser = "Opera"
	case strings.Contains(lower, "firefox/") || strings.Contains(lower, "fxios/"):
		browser = "Firefox"
	case strings.Contains(lower, "chrome/") || strings.Contains(lower, "crios/"):
		browser = "Chrome"
	case strings.Contains(lower, "safari/"):
		browser = "Safari"
	default:
		browser = "Other / unknown"
	}
	var osName string
	switch {
	case strings.Contains(lower, "android"):
		osName = "Android"
	case strings.Contains(lower, "iphone") || strings.Contains(lower, "ipad") || strings.Contains(lower, "cpu os ") || strings.Contains(lower, "ios "):
		osName = "iOS"
	case strings.Contains(lower, "windows"):
		osName = "Windows"
	case strings.Contains(lower, "mac os x") || strings.Contains(lower, "macintosh"):
		osName = "macOS"
	case strings.Contains(lower, "cros"):
		osName = "ChromeOS"
	case strings.Contains(lower, "linux"):
		osName = "Linux"
	default:
		osName = "Unknown OS"
	}
	switch {
	case strings.Contains(lower, "ipad") || strings.Contains(lower, "tablet"):
		device = "Tablet · " + osName
	case strings.Contains(lower, "mobile") || strings.Contains(lower, "iphone") || strings.Contains(lower, "android"):
		device = "Mobile · " + osName
	default:
		device = "Desktop/other · " + osName
	}
	return browser, device
}
