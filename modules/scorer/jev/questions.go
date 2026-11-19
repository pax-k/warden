package jev

// QuestionsVersion is part of the cache key and of every decision-log row.
// Change a question only with a new version, so the log stays comparable.
const QuestionsVersion = 1

// Question is one typed question, as the API takes it.
type Question struct {
	Type         string `json:"type"` // choice, score, noul
	Instructions string `json:"instructions"`
	// Criteria: map[string]string for choice (option → when it applies) and
	// noul ("true"/"false" → what counts), []string for score (levels from 0).
	Criteria any `json:"criteria,omitempty"`
}

// Questions v1. Each asks one thing and names the state fields it is about
// (Jev reads literally); criteria carry the boundary cases.
var Questions = map[string]Question{
	"intent": {
		Type: "choice",
		Instructions: "What is the source of this incident most likely doing, judging by `incident.rules`, `source` and `network`? " +
			"Base the answer only on the facts in the state.",
		Criteria: map[string]string{
			"credential_attack":   "Password guessing or credential stuffing against a login (many `source.failed_logins`, many `source.distinct_users`).",
			"exploit_attempt":     "Requests aimed at a specific vulnerability (`incident.cve`, `exploits`, exploit-like `source.path_classes`).",
			"recon_scan":          "Broad probing for what exists: many paths or services tried, nothing specific.",
			"benign_automation":   "Monitoring, a search crawler, a health check or a research scanner (`intel.benign`, `network.edge`).",
			"legit_user_error":    "A real user or client that is misconfigured: few attempts, few users, often a later success.",
			"not_enough_evidence": "The facts do not support any of the other options.",
		},
	},
	"credential_misuse": {
		Type: "noul",
		Instructions: "Do the facts indicate that an account was likely accessed by someone other than its owner? " +
			"Look at `source.success_after_failures`, `network` and `intel`.",
		Criteria: map[string]string{
			"true":  "`source.success_after_failures` is true together with signs of an attacker: a hosting network, many distinct users, reputation lists.",
			"false": "No login succeeded, or a success that fits a user retrying their own password.",
		},
	},
	"exploit_reached": {
		Type:         "score",
		Instructions: "How far did probing get toward something exploitable? Look at `source.http_status`, `source.path_classes`, `incident.cve` and `exploits`.",
		Criteria: []string{
			"No exploit probing.",
			"Probing, and every probe was refused (only 4xx in `source.http_status`).",
			"Some probes were answered 2xx or 3xx.",
			"A probe for a known-exploited CVE (an `exploits` entry with kev true) was answered 2xx.",
			"Signs of follow-up after a successful probe.",
		},
	},
	"collateral": {
		Type:         "noul",
		Instructions: "Would blocking this source likely affect legitimate users besides the attacker? Look at `network`, `intel.benign` and `host.behind_cdn`.",
		Criteria: map[string]string{
			"true":  "A CDN or WAF edge (`network.edge`), a shared or carrier network, a benign warninglist entry, or the host's own monitoring.",
			"false": "A single-tenant hosting or residential source acting alone.",
		},
	},
	"urgency": {
		Type:         "score",
		Instructions: "How soon should the operator look at this incident? Look at `incident.severity`, `source.success_after_failures` and `exploits`.",
		Criteria: []string{
			"A daily digest is fine.",
			"Today.",
			"Within the hour.",
			"Now.",
		},
	},
}

// intentVerdict maps the intent answer to the verdict the analyst gives,
// so both models can be compared in the decision log.
var intentVerdict = map[string]string{
	"credential_attack": "malicious", "exploit_attempt": "malicious",
	"recon_scan":        "suspicious",
	"benign_automation": "benign", "legit_user_error": "benign",
	"not_enough_evidence": "unknown",
}

var intentText = map[string]string{
	"credential_attack": "credential attack", "exploit_attempt": "exploit attempt", "recon_scan": "reconnaissance scan",
	"benign_automation": "benign automation", "legit_user_error": "a legitimate user's mistake", "not_enough_evidence": "not enough evidence",
}
