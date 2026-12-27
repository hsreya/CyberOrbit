# Runs the recording through the installed Suricata and its installed rules.
# One thread, so packets keep their order and every run gives the same answer.
# Works in its own temporary folder. Never touches the live log or the running service.
set -eu
config=/etc/suricata/suricata.yaml
rules=/var/lib/suricata/rules/suricata.rules
work=$(mktemp -d /tmp/cyberorbit-selftest.XXXXXX)
trap 'rm -rf "$work"' EXIT
xz -dc attacks.pcap.xz > "$work/attacks.pcap"
timeout 150 nice -n 5 suricata -c "$config" -r "$work/attacks.pcap" -l "$work" \
  --set unix-command.enabled=no --runmode single > "$work/console.txt" 2>&1 \
  || { tail -n 5 "$work/console.txt" >&2; exit 1; }
echo "#version $(suricata -V | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)"
echo "#rules $(grep -cE '^(alert|drop|reject)' "$rules")"
grep -E '^(alert|drop|reject)' "$rules" | grep -oE 'mitre_technique_id T[0-9]{4}' | sort | uniq -c \
  | awk '{print "#technique " $3 " " $1}'
grep -E '"event_type":"(alert|flow|http|tls|dns)"' "$work/eve.json"
echo "#end"
