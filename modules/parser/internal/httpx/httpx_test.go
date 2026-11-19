package httpx

import "testing"

func TestFill(t *testing.T) {
	f := map[string]string{"uri": "/%2E%65nv?x=1", "ua": "curl/8.5.0"}
	Fill(f)
	if f["path"] != "/.env" || f["service"] != "http" || f["ua_class"] == "" {
		t.Fatalf("got %v", f)
	}
	f = map[string]string{"path": "/Admin/?q", "service": "api"}
	Fill(f)
	if f["path"] != "/admin/" || f["service"] != "api" {
		t.Fatalf("got %v", f)
	}
}
