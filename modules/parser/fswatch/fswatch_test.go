package fswatch

import (
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

func TestParse(t *testing.T) {
	p := &Parser{}
	at := time.Date(2026, 11, 19, 3, 0, 0, 0, time.UTC)
	r := model.RawRecord{Tag: tag, Source: "uploads", Time: at, Line: "/var/www/html/wp-content/uploads/x.php", Meta: map[string]string{"op": "moved"}}
	if !p.Accepts(&r) {
		t.Fatal("not accepted")
	}
	evs, err := p.Parse(&r)
	if err != nil || len(evs) != 1 || evs[0].Kind != model.KindFileCreated || evs[0].Fields[model.FieldFile] != r.Line || evs[0].Fields[model.FieldOp] != "moved" || !evs[0].Time.Equal(at) {
		t.Fatalf("%+v %v", evs, err)
	}
	for _, bad := range []string{"x.php", "/a/../etc/passwd", "/a/b/", "/a\x00b"} {
		if _, err := p.Parse(&model.RawRecord{Tag: tag, Line: bad}); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
	if p.Accepts(&model.RawRecord{Tag: "nginx"}) {
		t.Fatal("accepts nginx")
	}
}
