# Run:  docker compose config --format json | conftest test --policy policy -
package main
import rego.v1

deny contains msg if { some n, s in input.services; s.privileged == true; msg := sprintf("%s: privileged mode", [n]) }
deny contains msg if { some n, s in input.services; s.network_mode == "host"; msg := sprintf("%s: host networking", [n]) }
deny contains msg if { some n, s in input.services; some v in s.volumes; contains(v.source, "docker.sock"); msg := sprintf("%s: mounts docker.sock", [n]) }
deny contains msg if { some n, s in input.services; not "no-new-privileges:true" in s.security_opt; msg := sprintf("%s: missing no-new-privileges", [n]) }
deny contains msg if { some n, s in input.services; not "ALL" in s.cap_drop; msg := sprintf("%s: must cap_drop ALL", [n]) }
deny contains msg if { some n, s in input.services; not s.read_only; msg := sprintf("%s: root filesystem not read-only", [n]) }
deny contains msg if { some n, s in input.services; not s.mem_limit; msg := sprintf("%s: no memory limit", [n]) }
deny contains msg if { some n, s in input.services; endswith(s.image, ":latest"); msg := sprintf("%s: uses :latest", [n]) }
