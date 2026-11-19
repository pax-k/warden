// Package export turns warden's conclusions into OCSF records for SIEMs
// (ADR 0008 §5): incidents as Detection Findings, actions as Network
// Remediation Activity, audit findings as Compliance Findings. Exporter
// modules only ship the records.
package export

import (
	"strings"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// OCSFVersion is the schema version the records follow.
const OCSFVersion = "1.3.0"

// Record is one OCSF event with a stable id for deduplication (exports are
// at least once).
type Record = module.ExportRecord

func metadata(id, host, version string) map[string]any {
	return map[string]any{
		"version": OCSFVersion,
		"uid":     id,
		"product": map[string]any{"name": "warden", "vendor_name": "warden", "version": version},
		"labels":  []string{"host:" + host},
	}
}

// SeverityID maps warden severities to OCSF severity_id (1 informational … 5 critical).
func SeverityID(s model.Severity) int {
	switch s {
	case model.SevLow:
		return 2
	case model.SevMedium:
		return 3
	case model.SevHigh:
		return 4
	case model.SevCritical:
		return 5
	}
	return 1
}

func ms(t time.Time) int64 { return t.UnixMilli() }

func srcIP(key string) string {
	for _, part := range strings.Split(key, "|") {
		if ip, ok := strings.CutPrefix(part, "src_ip:"); ok {
			return ip
		}
	}
	return ""
}

// Incident is a Detection Finding (class 2004). Activity 1 Create when the
// incident is new, 2 Update after.
func Incident(inc model.Incident, host, version string, isNew bool) Record {
	activity := 2
	if isNew {
		activity = 1
	}
	rules := map[string]bool{}
	var rl []string
	for _, s := range inc.Signals {
		if !rules[s.RuleID] {
			rules[s.RuleID] = true
			rl = append(rl, s.RuleID)
		}
	}
	status := map[model.IncidentState]int{model.IncidentOpen: 1, model.IncidentActioned: 2, model.IncidentClosed: 4}[inc.State]
	if status == 0 {
		status = 99
	}
	id := inc.ID + "@" + inc.Updated.UTC().Format(time.RFC3339Nano)
	o := map[string]any{
		"category_uid": 2, "class_uid": 2004, "activity_id": activity, "type_uid": 200400 + activity,
		"severity_id": SeverityID(inc.Severity), "time": ms(inc.Updated), "status_id": status, "status": string(inc.State),
		"metadata": metadata(id, host, version),
		"finding_info": map[string]any{
			"uid": inc.ID, "title": strings.Join(rl, ", "), "types": rl,
			"first_seen_time": ms(inc.Opened), "last_seen_time": ms(inc.Updated),
		},
		"message":  inc.Key,
		"unmapped": map[string]any{"key": inc.Key, "signals": len(inc.Signals)},
	}
	if ip := srcIP(inc.Key); ip != "" {
		o["evidences"] = []any{map[string]any{"src_endpoint": map[string]any{"ip": ip}}}
	}
	if l := inc.Labels; l != nil {
		var tech []any
		for _, a := range l.Attack {
			tech = append(tech, map[string]any{"technique": map[string]any{"uid": a}, "version": l.AttackVersion})
		}
		if len(tech) > 0 {
			o["attacks"] = tech
		}
		if len(l.CVE) > 0 {
			var v []any
			for _, c := range l.CVE {
				v = append(v, map[string]any{"cve": map[string]any{"uid": c}})
			}
			o["vulnerabilities"] = v
		}
		o["confidence_id"] = min(max(l.Confidence, 0), 3) // 0 unknown … 3 high, as warden's labels
	}
	if a := inc.Assessment; a != nil {
		o["finding_info"].(map[string]any)["desc"] = a.Summary
	}
	return Record{ID: id, Time: inc.Updated, OCSF: o}
}

// Action is a Network Remediation Activity (class 7003): a block, with its
// status (applied, dryrun, pending, denied, …) and the policy's reason.
func Action(a model.Action, decision, host, version string, at time.Time) Record {
	statusID := 99
	switch a.Status {
	case model.ActionApplied:
		statusID = 1 // success
	case model.ActionFailed, model.ActionDenied:
		statusID = 2 // failure
	}
	id := a.ID + "@" + string(a.Status)
	o := map[string]any{
		"category_uid": 7, "class_uid": 7003, "activity_id": 1, "type_uid": 700301,
		"severity_id": 1, "time": ms(at), "status_id": statusID, "status": string(a.Status),
		"metadata":    metadata(id, host, version),
		"remediation": map[string]any{"desc": a.Reason},
		"message":     string(a.Kind) + " " + a.Target,
		"unmapped": map[string]any{"action_id": a.ID, "kind": string(a.Kind), "target": a.Target, "ttl_seconds": int64(a.TTL.Seconds()),
			"by": a.By, "decision": decision, "incident_id": a.IncidentID},
	}
	if a.Kind == model.ActBlockIP {
		o["src_endpoint"] = map[string]any{"ip": a.Target}
	}
	if a.ApprovedBy != "" {
		u := o["unmapped"].(map[string]any)
		u["approved_by"] = a.ApprovedBy
		if a.ApprovedAt != nil {
			u["approved_at"] = ms(*a.ApprovedAt)
		}
	}
	return Record{ID: id, Time: at, OCSF: o}
}

// Finding is a Compliance Finding (class 2003): activity 1 Create when it
// appeared in an audit, 3 Close when it was resolved.
func Finding(f model.Finding, resolved bool, host, version string, at time.Time) Record {
	activity, status := 1, "Fail"
	if resolved {
		activity, status = 3, "Pass"
	}
	id := f.CheckID + "@" + at.UTC().Format(time.RFC3339Nano)
	o := map[string]any{
		"category_uid": 2, "class_uid": 2003, "activity_id": activity, "type_uid": 200300 + activity,
		"severity_id": SeverityID(f.Severity), "time": ms(at),
		"metadata":     metadata(id, host, version),
		"finding_info": map[string]any{"uid": f.CheckID, "title": f.Title, "desc": f.Detail},
		"compliance":   map[string]any{"control": f.CheckID, "status": status},
		"remediation":  map[string]any{"desc": f.Remediation},
		"unmapped":     map[string]any{"auditor": f.Auditor},
	}
	return Record{ID: id, Time: at, OCSF: o}
}
