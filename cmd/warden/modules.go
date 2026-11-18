package main

// Built-in modules. Each registers itself in init(). Linux-only modules
// (actuator.nftables) are compiled in only on Linux.
import (
	_ "github.com/pax-k/warden/modules/actuator/dryrun"
	_ "github.com/pax-k/warden/modules/analyst/anthropic"
	_ "github.com/pax-k/warden/modules/analyst/openaicompat"
	_ "github.com/pax-k/warden/modules/auditor/listeners"
	_ "github.com/pax-k/warden/modules/auditor/lynis"
	_ "github.com/pax-k/warden/modules/auditor/sshd"
	_ "github.com/pax-k/warden/modules/auditor/suid"
	_ "github.com/pax-k/warden/modules/auditor/sysctl"
	_ "github.com/pax-k/warden/modules/auditor/updates"
	_ "github.com/pax-k/warden/modules/chat/anthropic"
	_ "github.com/pax-k/warden/modules/chat/offline"
	_ "github.com/pax-k/warden/modules/detector/pathprobe"
	_ "github.com/pax-k/warden/modules/detector/threshold"
	_ "github.com/pax-k/warden/modules/enricher/geoip"
	_ "github.com/pax-k/warden/modules/notifier/stdout"
	_ "github.com/pax-k/warden/modules/notifier/webhook"
	_ "github.com/pax-k/warden/modules/parser/nginx"
	_ "github.com/pax-k/warden/modules/parser/sshd"
	_ "github.com/pax-k/warden/modules/source/file"
	_ "github.com/pax-k/warden/modules/source/journald"
	_ "github.com/pax-k/warden/modules/source/replay"
)
