package intel

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestIPPattern(t *testing.T) {
	for pattern, want := range map[string]string{
		"[ipv4-addr:value = '198.51.100.7']":                                         "198.51.100.7/32",
		"[ipv4-addr:value = '198.51.100.0/24'] OR [ipv6-addr:value = '2001:db8::1']": "198.51.100.0/24,2001:db8::1/128",
		"[ipv4-addr:value = '198.51.100.7' OR ipv4-addr:value = '203.0.113.9']":      "198.51.100.7/32,203.0.113.9/32",
		"[ipv4-addr:value = '198.51.100.7' AND network-traffic:dst_port = 443]":      "",
		"[domain-name:value = 'evil.example']":                                       "",
		"[ipv4-addr:value = '198.51.100.7'] WITHIN 300 SECONDS":                      "",
		"[ipv4-addr:value = 'not-an-ip']":                                            "",
	} {
		ps, ok := IPPattern(pattern)
		var got []string
		for _, p := range ps {
			got = append(got, p.String())
		}
		if (want == "") == ok || strings.Join(got, ",") != want && ok {
			t.Errorf("%s: %v %v, want %q", pattern, got, ok, want)
		}
	}
}

func TestTAXIIAndMISP(t *testing.T) {
	future := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	pages := []string{
		`{"more":true,"next":"p2","objects":[
		  {"type":"indicator","id":"indicator--1","pattern_type":"stix","pattern":"[ipv4-addr:value = '198.51.100.7']","valid_until":"` + future + `"},
		  {"type":"indicator","id":"indicator--2","pattern_type":"stix","pattern":"[ipv4-addr:value = '198.51.100.8']","revoked":true},
		  {"type":"indicator","id":"indicator--3","pattern_type":"stix","pattern":"[ipv4-addr:value = '198.51.100.9']","valid_until":"` + past + `"},
		  {"type":"malware","id":"malware--1","name":"x"}]}`,
		`{"more":false,"objects":[
		  {"type":"indicator","id":"indicator--4","pattern_type":"stix","pattern":"[ipv4-addr:value = '203.0.113.0/28'] OR [ipv6-addr:value = '2001:db8::7']"},
		  {"type":"indicator","id":"indicator--5","pattern_type":"stix","pattern":"[ipv4-addr:value = '192.0.2.1' AND network-traffic:dst_port = 22]"},
		  {"type":"indicator","id":"indicator--6","pattern_type":"sigma","pattern":"title: x"}]}`,
	}
	var gotAccept, gotAuth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAccept = append(gotAccept, r.Header.Get("Accept"))
		gotAuth = append(gotAuth, r.Header.Get("Authorization"))
		if r.URL.Query().Get("next") == "p2" {
			w.Write([]byte(pages[1]))
			return
		}
		w.Write([]byte(pages[0]))
	}))
	defer srv.Close()
	t.Setenv("OPENCTI_TOKEN", "Bearer cti")
	dir := t.TempDir()
	now := time.Now()
	tx := List{Name: "opencti-c2", URL: srv.URL + "/taxii2/root/collections/abc/objects/?match[type]=indicator", Format: "taxii", KeyEnv: "OPENCTI_TOKEN", KeyHeader: "Authorization"}
	if r := Update(context.Background(), nil, dir, []List{tx}, now, true); r[0].Err != nil || r[0].Count != 3 {
		t.Fatalf("taxii: %+v", r[0])
	}
	if len(gotAccept) != 2 || gotAccept[0] != "application/taxii+json;version=2.1" || gotAuth[1] != "Bearer cti" {
		t.Fatalf("requests: %v %v", gotAccept, gotAuth)
	}
	set, _, _ := Load(dir, []List{tx}, now, nil)
	for ip, want := range map[string]bool{"198.51.100.7": true, "198.51.100.8": false, "198.51.100.9": false, "203.0.113.5": true, "2001:db8::7": true, "192.0.2.1": false} {
		if _, ok := set.Lookup(netip.MustParseAddr(ip)); ok != want {
			t.Errorf("%s listed=%v, want %v", ip, ok, want)
		}
	}

	var mispBody string
	misp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mispBody = string(b)
		json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{"Attribute": []any{
			map[string]any{"type": "ip-dst", "value": "198.51.100.30", "to_ids": true},
			map[string]any{"type": "ip-src|port", "value": "198.51.100.41|4444", "to_ids": true},
			map[string]any{"type": "ip-dst", "value": "198.51.100.32", "to_ids": false},
			map[string]any{"type": "domain", "value": "evil.example", "to_ids": true},
		}}})
	}))
	defer misp.Close()
	t.Setenv("MISP_KEY", "misp-key")
	ml := List{Name: "misp", URL: misp.URL + "/attributes/restSearch", Format: "misp", KeyEnv: "MISP_KEY", KeyHeader: "Authorization",
		PostBody: `{"returnFormat":"json","type":["ip-src","ip-dst","ip-src|port","ip-dst|port"],"to_ids":true,"last":"30d"}`}
	if r := Update(context.Background(), nil, dir, []List{ml}, now, true); r[0].Err != nil || r[0].Count != 2 {
		t.Fatalf("misp: %+v", r[0])
	}
	if !strings.Contains(mispBody, `"to_ids":true`) {
		t.Fatalf("misp body: %s", mispBody)
	}
}
