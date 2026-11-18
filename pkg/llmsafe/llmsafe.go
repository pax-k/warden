// Package llmsafe marks attacker-controllable data before it is shown to a
// language model.
package llmsafe

import "encoding/json"

// Untrusted renders v as JSON inside an <untrusted_log_data> block. Go's JSON
// encoder escapes <, > and & as < etc., so text inside v cannot close the
// block or open a new one.
func Untrusted(v any) string {
	b, _ := json.Marshal(v)
	return "<untrusted_log_data>\n" + string(b) + "\n</untrusted_log_data>"
}
