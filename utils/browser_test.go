package utils

import "testing"

func TestBrowserName(t *testing.T) {
	const webkit = "AppleWebKit/537.36 (KHTML, like Gecko)"
	tests := []struct {
		name      string
		userAgent string
		want      string
	}{
		{"Chrome", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) " + webkit + " Chrome/140.0.0.0 Safari/537.36", "Chrome on Windows"},
		{"Edge names Chrome too", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) " + webkit + " Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0", "Edge on Windows"},
		{"Opera names Chrome too", "Mozilla/5.0 (X11; Linux x86_64) " + webkit + " Chrome/140.0.0.0 Safari/537.36 OPR/120.0.0.0", "Opera on Linux"},
		{"Samsung Internet names Chrome too", "Mozilla/5.0 (Linux; Android 16; SM-S931B) " + webkit + " SamsungBrowser/28.0 Chrome/130.0.0.0 Mobile Safari/537.36", "Samsung Internet on Android"},
		{"Firefox", "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", "Firefox on Linux"},
		{"ChromeOS", "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) " + webkit + " Chrome/140.0.0.0 Safari/537.36", "Chrome on ChromeOS"},
		{"Chrome on a Mac", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) " + webkit + " Chrome/140.0.0.0 Safari/537.36", "Chrome on Mac"},
		{"Safari on a Mac could be an iPad", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15", "Safari on Mac or iPad"},
		{"Chrome on an iPad asking for desktop pages", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/140.0 Mobile/15E148 Safari/604.1", "Chrome on Mac or iPad"},
		{"Firefox on an iPhone", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/140.0 Mobile/15E148 Safari/605.1.15", "Firefox on iPhone"},
		{"no platform", "Firefox/140.0", "Firefox"},
		{"no browser", "Mozilla/5.0 (Windows NT 10.0)", "an unknown browser on Windows"},
		{"something else", "curl/8.15.0 <script>alert(1)</script>", "an unknown browser"},
		{"empty", "", "an unknown browser"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := BrowserName(tt.userAgent); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}
