package model

import "testing"

func TestKnownKind(t *testing.T) {
	for k, want := range map[string]bool{
		KindAuthFail: true, KindHTTPRequest: true, KindIntegrationFinding: true, KindServiceFault: true, KindFileYara: true, KindFileCreated: true,
		"derived.scan_then_login": true, "custom.myapp_login": true,
		"derived.": false, "custom.": false, "": false, "http.request": false, "auth": false,
	} {
		if got := KnownKind(k); got != want {
			t.Errorf("KnownKind(%q) = %v, want %v", k, got, want)
		}
	}
	seen := map[string]bool{}
	for _, ki := range Kinds {
		if seen[ki.Kind] || ki.Type == "" || ki.Owner == "" {
			t.Errorf("bad or duplicate kind entry %+v", ki)
		}
		seen[ki.Kind] = true
	}
}
