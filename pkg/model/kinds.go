package model

import "strings"

// Event kinds. Every kind a parser, the core or an integration emits is
// declared here once, with its owner and fields in Kinds. The dashboard gets
// the same list through tygo (`make gen-types`).
const (
	KindAuthFail    = "auth.fail"
	KindAuthOK      = "auth.ok"
	KindAuthInvalid = "auth.invalid_user"
	KindAuthPreauth = "auth.preauth_disconnect"
	KindHTTPRequest = "http.req"
	// KindIntegrationFinding is a finding submitted by an integration:
	// untrusted, for correlation only.
	KindIntegrationFinding = "integration.finding"
	// KindServiceFault is a service crash or fault (segfault, core dump, OOM
	// kill, memory limit, JVM fatal error, a restart). parser.fault (E2).
	KindServiceFault = "service.fault"
	// KindFileYara is a file that matched a YARA rule in a `warden scan`
	// run (I7a). The scan job sends the hit; the daemon makes the event.
	KindFileYara = "file.yara"
	// KindHarden is a `warden harden` apply, failure or rollback, sent by
	// the operator's command over the ctl socket (F2).
	KindHarden = "host.harden"
	// KindFileCreated is a file written or moved into a watched directory
	// (source.fswatch, I8b). It carries the name only: nothing reads the
	// file but the scan job.
	KindFileCreated = "file.created"
	// KindProcExec is a process execution: auditd's execve records, put
	// together by parser.auditd (E5). No src_ip.
	KindProcExec = "proc.exec"
)

// Kind families: any kind with one of these prefixes is valid. Derived
// events (E6) are made by warden from other events; custom kinds are an
// operator's own, emitted by parser.regex or parser.json.
const (
	FamilyDerived = "derived."
	FamilyCustom  = "custom."
)

// Well-known event field names. Parsers that fill one of these use the
// name here, so rules and detectors work the same on every log format.
const (
	FieldService     = "service" // ssh, http, …
	FieldMethod      = "method"  // HTTP method, or the SSH auth method
	FieldPort        = "port"
	FieldPath        = "path" // normalized: no query, decoded once, lower case
	FieldURI         = "uri"  // the raw request target
	FieldStatus      = "status"
	FieldBytes       = "bytes"
	FieldReferer     = "referer"
	FieldUA          = "ua"
	FieldUAClass     = "ua_class"
	FieldProto       = "proto"
	FieldReason      = "reason"
	FieldInvalidUser = "invalid_user"
	FieldTitle       = "title"
	FieldRef         = "ref"
	// service.fault (E2)
	FieldFault   = "fault"   // segv, abort, core, oom, memlimit, jvm-fatal, restart
	FieldUnit    = "unit"    // systemd unit
	FieldComm    = "comm"    // program name
	FieldPID     = "pid"     // the process that broke
	FieldUID     = "uid"     // its user id
	FieldSignal  = "signal"  // SEGV, ABRT, …
	FieldOrigin  = "origin"  // kernel, systemd-coredump, systemd, nginx, php-fpm, php, jvm
	FieldPlanned = "planned" // "true" for an operator's restart
	FieldPool    = "pool"    // PHP-FPM pool
	FieldUptime  = "uptime"  // seconds the process ran before it broke, when the log says (PHP-FPM)

	FieldFile     = "file"    // absolute path of a scanned file
	FieldRule     = "rule"    // the rule id that matched
	FieldPack     = "pack"    // the rule's pack
	FieldSHA256   = "sha256"  // the file's content hash
	FieldAuthor   = "author"  // the rule's author
	FieldLicense  = "license" // the rule's licence
	FieldMTime    = "mtime"   // a file's modification time, RFC 3339
	FieldOp       = "op"      // file.created: written or moved
	FieldSeverity = "severity"
	// host.harden (F2)
	FieldResult = "result" // applied, failed, rolled_back
	FieldBackup = "backup" // the backup's name under /var/lib/warden/harden

	// proc.exec (E5); also uid, pid and comm above.
	FieldExe        = "exe"         // the program's path
	FieldArgv       = "argv"        // UNTRUSTED: the arguments, quoted and bounded
	FieldCwd        = "cwd"         // working directory
	FieldPPID       = "ppid"        // parent process id
	FieldParentComm = "parent_comm" // the parent's program, when its exec was seen
	FieldAuditKey   = "audit_key"   // the audit rule's key, e.g. warden-exec
	FieldAUID       = "auid"        // the login uid; 4294967295 (unset) for a service

	// Any event from a container's log (R7, the Docker journald driver).
	FieldContainer = "container" // the container's name
	FieldImage     = "image"     // its image
)

// KindInfo describes one event kind.
type KindInfo struct {
	Kind string `json:"kind"`
	// Type groups kinds: auth, http, integration, runtime, derived, custom.
	Type string `json:"type"`
	// Owner is the module or package that emits it.
	Owner       string `json:"owner"`
	Description string `json:"description"`
	// Fields are the well-known fields the kind usually carries.
	Fields []string `json:"fields,omitempty"`
	// Family is true for a prefix ("derived.") that covers many kinds.
	Family bool `json:"family,omitempty"`
}

// Kinds is the event schema: every declared kind and family.
var Kinds = []KindInfo{
	{Kind: KindAuthFail, Type: "auth", Owner: "parser.sshd", Description: "A failed login", Fields: []string{FieldService, FieldMethod, FieldPort, FieldInvalidUser, FieldReason}},
	{Kind: KindAuthOK, Type: "auth", Owner: "parser.sshd", Description: "A successful login", Fields: []string{FieldService, FieldMethod, FieldPort}},
	{Kind: KindAuthInvalid, Type: "auth", Owner: "parser.sshd", Description: "A login attempt for a user that does not exist", Fields: []string{FieldService, FieldPort}},
	{Kind: KindAuthPreauth, Type: "auth", Owner: "parser.sshd", Description: "A connection closed before authentication", Fields: []string{FieldService, FieldPort, FieldReason}},
	{Kind: KindHTTPRequest, Type: "http", Owner: "parser.nginx", Description: "One HTTP request from an access log", Fields: []string{FieldService, FieldMethod, FieldPath, FieldURI, FieldStatus, FieldBytes, FieldReferer, FieldUA, FieldUAClass, FieldProto}},
	{Kind: KindIntegrationFinding, Type: "integration", Owner: "core", Description: "A finding an integration submitted (untrusted)", Fields: []string{FieldTitle, FieldRef}},
	{Kind: KindServiceFault, Type: "runtime", Owner: "parser.fault", Description: "A service crashed or reported a fault (no src_ip)", Fields: []string{FieldFault, FieldUnit, FieldComm, FieldPID, FieldUID, FieldSignal, FieldOrigin, FieldPlanned, FieldPool, FieldUptime}},
	{Kind: KindFileYara, Type: "file", Owner: "warden scan", Description: "A file matched a YARA rule (no src_ip)", Fields: []string{FieldFile, FieldRule, FieldPack, FieldSHA256, FieldAuthor, FieldLicense, FieldSeverity, FieldMTime}},
	{Kind: KindHarden, Type: "host", Owner: "warden harden", Description: "warden harden applied fixes, failed, or rolled back (no src_ip)", Fields: []string{FieldResult, FieldBackup, FieldTitle}},
	{Kind: KindFileCreated, Type: "file", Owner: "parser.fswatch", Description: "A file was written or moved into a watched directory (no src_ip)", Fields: []string{FieldFile, FieldOp}},
	{Kind: KindProcExec, Type: "runtime", Owner: "parser.auditd", Description: "A process was executed (auditd; no src_ip)", Fields: []string{FieldExe, FieldArgv, FieldCwd, FieldUID, FieldPID, FieldPPID, FieldComm, FieldParentComm, FieldAuditKey, FieldAUID}},
	{Kind: FamilyDerived, Type: "derived", Owner: "planned (E6)", Description: "Events warden derives from other events", Family: true},
	{Kind: FamilyCustom, Type: "custom", Owner: "parser.regex, parser.json", Description: "An operator's own kinds", Family: true},
}

// KnownKind reports whether k is a declared kind or belongs to a declared
// family (a family needs a name after its prefix).
func KnownKind(k string) bool {
	for _, ki := range Kinds {
		if ki.Family {
			if len(k) > len(ki.Kind) && strings.HasPrefix(k, ki.Kind) {
				return true
			}
		} else if k == ki.Kind {
			return true
		}
	}
	return false
}
