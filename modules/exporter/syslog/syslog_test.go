package syslog

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/module"
)

func TestSyslogUDPAndCEF(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	for _, format := range []string{"json", "cef"} {
		var n yaml.Node
		yaml.Unmarshal([]byte("address: "+pc.LocalAddr().String()+"\nformat: "+format+"\n"), &n)
		x := &Exporter{}
		if err := x.Provision(context.Background(), module.Deps{Host: "web1"}, n.Content[0]); err != nil {
			t.Fatal(err)
		}
		rec := module.ExportRecord{ID: "a1@applied", Time: time.Unix(1_800_000_000, 0), OCSF: map[string]any{
			"class_uid": 7003, "severity_id": 1, "status": "applied", "message": "block_ip 198.51.100.7 | x=y",
			"src_endpoint": map[string]any{"ip": "198.51.100.7"}}}
		if err := x.Export(context.Background(), []module.ExportRecord{rec}); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4096)
		pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		n2, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		msg := string(buf[:n2])
		if !strings.HasPrefix(msg, "<134>1 2027-01-15T08:00:00Z web1 warden - 7003 - ") {
			t.Fatalf("%s header: %q", format, msg)
		}
		if format == "cef" && !strings.Contains(msg, `CEF:0|warden|warden|`) || format == "cef" && !strings.Contains(msg, `src=198.51.100.7`) || format == "cef" && !strings.Contains(msg, `msg=block_ip 198.51.100.7 | x\=y`) {
			t.Fatalf("cef: %q", msg)
		}
		if format == "json" && !strings.Contains(msg, `"class_uid":7003`) {
			t.Fatalf("json: %q", msg)
		}
	}
}
