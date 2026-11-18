// Package uaclass sorts HTTP User-Agent strings into coarse classes that rules
// and the evidence builder can use: scanner, tool, bot, browser, empty, other.
//
// Classification is by case-insensitive substring, in class order: the first
// class with a matching marker wins. Scanners are only recognised by explicit
// markers (they often pretend to be browsers otherwise), so "browser" means
// "claims to be a browser", not "is a person".
package uaclass

import "strings"

// Classes, in the order they are checked.
const (
	Empty   = "empty"
	Scanner = "scanner"
	Tool    = "tool"
	Bot     = "bot"
	Browser = "browser"
	Other   = "other"
)

// Class lists the markers for one class.
type Class struct {
	Name    string
	Markers []string // lower-case substrings
}

// Default is the built-in table. Keep markers specific: a too-short marker
// (e.g. "bot") would misfile scanners that mention it.
var Default = []Class{
	{Scanner, []string{
		"sqlmap", "nikto", "nuclei", "projectdiscovery", "zgrab", "masscan", "zmap", "nmap scripting engine", "nmap",
		"wpscan", "dirbuster", "gobuster", "dirb/", "ffuf", "fuzz faster u fool", "feroxbuster", "wfuzz", "acunetix", "nessus",
		"openvas", "qualys", "netsparker", "burp", "whatweb", "jaeles", "arachni", "w3af", "skipfish",
		"commix", "xsstrike", "hydra", "censysinspect", "expanse", "l9scan", "leakix", "internet-measurement",
	}},
	{Tool, []string{
		"curl/", "wget/", "python-requests", "python-urllib", "python-httpx", "python/", "aiohttp", "go-http-client",
		"java/", "okhttp", "apache-httpclient", "libwww-perl", "lwp::", "node-fetch", "axios/", "undici",
		"httpie", "powershell", "winhttp", "scrapy", "guzzlehttp", "ruby", "php/", "rust-reqwest", "reqwest/",
	}},
	{Bot, []string{
		"googlebot", "google-inspectiontool", "bingbot", "duckduckbot", "yandexbot", "baiduspider", "applebot",
		"facebookexternalhit", "twitterbot", "slackbot", "discordbot", "linkedinbot", "telegrambot", "whatsapp",
		"ahrefsbot", "semrushbot", "mj12bot", "dotbot", "petalbot", "bytespider", "gptbot", "chatgpt-user",
		"claudebot", "claude-web", "ccbot", "amazonbot", "perplexitybot", "uptimerobot", "pingdom",
		"bot/", "bot;", "crawler", "spider",
	}},
	{Browser, []string{"mozilla/5.0", "opera/"}},
}

// Classifier classifies User-Agent strings with a table.
type Classifier struct{ classes []Class }

// New returns a classifier for the given table (Default if nil).
func New(table []Class) *Classifier {
	if table == nil {
		table = Default
	}
	cs := make([]Class, len(table))
	for i, c := range table {
		ms := make([]string, len(c.Markers))
		for j, m := range c.Markers {
			ms[j] = strings.ToLower(m)
		}
		cs[i] = Class{Name: c.Name, Markers: ms}
	}
	return &Classifier{classes: cs}
}

// Classify returns the class of ua.
func (c *Classifier) Classify(ua string) string {
	ua = strings.TrimSpace(ua)
	if ua == "" || ua == "-" {
		return Empty
	}
	lower := strings.ToLower(ua)
	for _, cl := range c.classes {
		for _, m := range cl.Markers {
			if strings.Contains(lower, m) {
				return cl.Name
			}
		}
	}
	return Other
}

var std = New(nil)

// Classify uses the default table.
func Classify(ua string) string { return std.Classify(ua) }
