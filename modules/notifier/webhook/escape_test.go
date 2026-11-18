package webhook

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func notifier(t *testing.T, cfg string) *Notifier {
	t.Helper()
	var n yaml.Node
	_ = yaml.Unmarshal([]byte(cfg), &n)
	w := &Notifier{}
	if err := w.Provision(context.Background(), module.Deps{}, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	return w
}

// Report text comes from logs and models; it must not break out of the code
// block or add links and mentions.
func TestChatFormatsEscape(t *testing.T) {
	evil := "summary\n```\n<https://evil.example|Approve ban> <!channel> @everyone **bold**"
	r := model.Report{Title: "t <!here>", Body: evil, Severity: model.SevHigh}

	b, err := notifier(t, "url: https://hooks.example/x\nformat: slack").Body(r)
	if err != nil {
		t.Fatal(err)
	}
	var slack map[string]string
	_ = json.Unmarshal(b, &slack)
	text := slack["text"]
	if strings.Count(text, "```") != 2 || strings.Contains(text, "<https") || strings.Contains(text, "<!channel>") || strings.Contains(text, "<!here>") {
		t.Fatalf("slack text not escaped: %q", text)
	}

	b, err = notifier(t, "url: https://hooks.example/x\nformat: discord").Body(r)
	if err != nil {
		t.Fatal(err)
	}
	var discord struct {
		Content         string `json:"content"`
		AllowedMentions struct {
			Parse []string `json:"parse"`
		} `json:"allowed_mentions"`
	}
	_ = json.Unmarshal(b, &discord)
	if strings.Count(discord.Content, "```") != 2 || discord.AllowedMentions.Parse == nil || len(discord.AllowedMentions.Parse) != 0 {
		t.Fatalf("discord payload not safe: %s", b)
	}
}

// The webhook URL carries its secret in the path; a network error must not
// put it in the log.
func TestErrorHidesURL(t *testing.T) {
	w := notifier(t, "url: http://127.0.0.1:1/services/T000/B000/SECRETTOKEN\nformat: slack\nretries: 0")
	err := w.Notify(context.Background(), model.Report{Title: "t", Body: "b", Severity: model.SevHigh})
	if err == nil {
		t.Fatal("expected a connection error")
	}
	if strings.Contains(err.Error(), "SECRETTOKEN") || strings.Contains(err.Error(), "/services/") {
		t.Fatalf("error leaks the URL: %v", err)
	}
}

func TestTruncateRuneSafe(t *testing.T) {
	s := strings.Repeat("é", 10) // 2 bytes each
	got := truncate(s, 8)
	if !strings.HasSuffix(got, "...") || !json.Valid([]byte(`"`+got+`"`)) || strings.ContainsRune(got, '�') {
		t.Fatalf("bad cut: %q", got)
	}
}
