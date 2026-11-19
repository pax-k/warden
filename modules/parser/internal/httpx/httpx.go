// Package httpx holds what every HTTP access-log parser does the same way,
// so detectors see one shape of http.req event whatever the log format.
package httpx

import (
	"net/url"
	"strings"

	"github.com/pax-k/warden/modules/parser/uaclass"
	"github.com/pax-k/warden/pkg/model"
)

// NormalizePath strips the query and decodes percent-escapes once so detectors
// match "/%2eenv" like "/.env".
func NormalizePath(uri string) string {
	if i := strings.IndexAny(uri, "?#"); i >= 0 {
		uri = uri[:i]
	}
	if u, err := url.PathUnescape(uri); err == nil {
		uri = u
	}
	return strings.ToLower(uri)
}

// Fill completes the well-known fields of an http.req event from the ones a
// generic parser mapped: path from uri, ua_class from ua, service http.
// Fields the mapping set already are kept.
func Fill(f map[string]string) {
	if _, ok := f[model.FieldPath]; !ok {
		if uri, ok := f[model.FieldURI]; ok {
			f[model.FieldPath] = NormalizePath(uri)
		}
	} else {
		f[model.FieldPath] = NormalizePath(f[model.FieldPath])
	}
	if ua, ok := f[model.FieldUA]; ok {
		if _, set := f[model.FieldUAClass]; !set {
			f[model.FieldUAClass] = uaclass.Classify(ua)
		}
	}
	if _, ok := f[model.FieldService]; !ok {
		f[model.FieldService] = "http"
	}
}
