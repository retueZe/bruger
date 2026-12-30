package utils

import "strings"

const (
	unknownBrowser = "an unknown browser"
	macPlatform    = "Mac"
)

type userAgentToken struct {
	token string
	name  string
}

// the first match wins: most browsers also name the ones they are based on
var browserTokens = []userAgentToken{
	{"Edg/", "Edge"},
	{"EdgA/", "Edge"},
	{"EdgiOS/", "Edge"},
	{"OPR/", "Opera"},
	{"OPT/", "Opera"},
	{"SamsungBrowser/", "Samsung Internet"},
	{"Firefox/", "Firefox"},
	{"FxiOS/", "Firefox"},
	{"Chrome/", "Chrome"},
	{"CriOS/", "Chrome"},
	{"Safari/", "Safari"},
}

var platformTokens = []userAgentToken{
	{"iPhone", "iPhone"},
	{"iPad", "iPad"},
	{"Android", "Android"},
	{"Windows", "Windows"},
	{"CrOS", "ChromeOS"},
	{"Macintosh", macPlatform},
	{"Linux", "Linux"},
}

// BrowserName returns only names from the lists above, because the header can contain anything.
func BrowserName(userAgent string) string {
	browser, platform := findToken(browserTokens, userAgent), findToken(platformTokens, userAgent)
	if platform == macPlatform && (browser == "Safari" || strings.Contains(userAgent, "iOS/")) {
		platform = "Mac or iPad" // browsers on an iPad ask for desktop pages by naming a Mac
	}
	switch {
	case browser == "" && platform == "":
		return unknownBrowser
	case browser == "":
		return unknownBrowser + " on " + platform
	case platform == "":
		return browser
	default:
		return browser + " on " + platform
	}
}

func findToken(tokens []userAgentToken, userAgent string) string {
	for _, t := range tokens {
		if strings.Contains(userAgent, t.token) {
			return t.name
		}
	}
	return ""
}
