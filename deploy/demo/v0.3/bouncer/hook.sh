#!/bin/sh
# cs-custom-bouncer calls: hook.sh add|del <value> <duration> <reason> <json>
echo "$(date -u +%H:%M:%S) $1 $2 $3 $4" >> /var/log/bouncer-decisions.log
