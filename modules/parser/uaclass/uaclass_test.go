package uaclass

import "testing"

func TestClassify(t *testing.T) {
	tests := []struct{ ua, want string }{
		{"", Empty},
		{"-", Empty},
		{"   ", Empty},
		{"sqlmap/1.7.11#stable (https://sqlmap.org)", Scanner},
		{"Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000562)", Scanner},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36 nuclei", Scanner},
		{"Mozilla/5.0 zgrab/0.x", Scanner},
		{"masscan/1.3 (https://github.com/robertdavidgraham/masscan)", Scanner},
		{"Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)", Scanner},
		{"WPScan v3.8.25 (https://wpscan.com/wordpress-security-scanner)", Scanner},
		{"Fuzz Faster U Fool v2.1.0-dev", Scanner}, // ffuf's default UA
		{"curl/8.4.0", Tool},
		{"python-requests/2.31.0", Tool},
		{"Go-http-client/1.1", Tool},
		{"Wget/1.21.4", Tool},
		{"okhttp/4.12.0", Tool},
		{"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", Bot},
		{"Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)", Bot},
		{"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)", Bot},
		{"Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)", Bot},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36", Browser},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1", Browser},
		{"Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0", Browser},
		{"SomethingCustom/1.0", Other},
	}
	for _, tt := range tests {
		if got := Classify(tt.ua); got != tt.want {
			t.Errorf("Classify(%q) = %s, want %s", tt.ua, got, tt.want)
		}
	}
}

func TestCustomTable(t *testing.T) {
	c := New([]Class{{Name: Scanner, Markers: []string{"MyScanner"}}})
	if got := c.Classify("myscanner/1.0"); got != Scanner {
		t.Fatalf("custom markers are case-insensitive, got %s", got)
	}
	if got := c.Classify("curl/8"); got != Other {
		t.Fatalf("custom table replaces the default, got %s", got)
	}
}
