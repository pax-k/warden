package chat_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/pax-k/warden/internal/chat"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/drafts"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/module"

	_ "github.com/pax-k/warden/internal/scan" // the yara section
)

// The I8c proof, from chat: the model drafts a YARA rule from a sample the
// operator pasted; the draft waits with its clean scan pending, and chat
// has no tool that approves or promotes it.
func TestChatDraftsYaraRule(t *testing.T) {
	withEngine(t, nil, func(e *core.Engine) {
		ctx := context.Background()
		text := "yara:\n  author: chat\n  license: MIT\n  source: |\n    rule php_assert_cookie { strings: $a = /assert\\s*\\(\\s*\\$_COOKIE\\s*\\[/ condition: $a }\n"
		in, _ := json.Marshal(map[string]string{"yaml": text, "rationale": "the sample asserts a cookie"})
		p := &scripted{turns: []module.ChatResponse{
			{Stop: module.ChatStopToolUse, Calls: []module.ChatToolCall{call("d1", "draft_rule", string(in))}},
			{Stop: module.ChatStopEnd, Text: "drafted"},
		}}
		svc := chat.NewWith(e, p, "test", chatCfg(), nil)
		svc.SetDrafts(drafts.New(e, "", nil))
		conv, _ := svc.Create(ctx)
		var evs []chat.Event
		if err := svc.Send(ctx, conv.ID, "write a YARA rule for this: <?php assert($_COOKIE['k']); ?>", nil, collect(&evs)); err != nil {
			t.Fatal(err)
		}
		ds, _ := e.Store().ListDrafts(ctx, store.DraftPending, 10)
		if len(ds) != 1 || ds[0].RuleID != "php-assert-cookie" || ds[0].By != "chat:test" || !strings.Contains(string(ds[0].Result), `"pending":true`) {
			t.Fatalf("drafts: %+v", ds)
		}
		for _, tl := range p.seen[0].Tools {
			for _, bad := range []string{"approve", "promote", "enable", "load"} {
				if strings.Contains(tl.Name, bad) {
					t.Errorf("chat offers %s", tl.Name)
				}
			}
		}
	})
}
