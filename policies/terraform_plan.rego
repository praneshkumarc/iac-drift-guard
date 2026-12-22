# Guardrails over `terraform show -json <plan>` output, for real root modules.
# Used by verify_terraform(run_plan=True).
#
# Fixes over the original blueprint rules:
# - checks create AND update (drift fixes are updates; create-only missed them)
# - treats protocol "-1" (all traffic) as covering every port
# - covers standalone rule resources, not just inline aws_security_group ingress
# - adds the "S3 encryption disabled" rule the blueprint described but omitted
package terraform

import rego.v1

sensitive_ports := {22, 3389, 3306, 5432, 1433, 6379, 27017}

world_cidrs := {"0.0.0.0/0", "::/0"}

writes(rc) if "create" in rc.change.actions

writes(rc) if "update" in rc.change.actions

covers_port(rule, _) if rule.protocol == "-1"

covers_port(rule, _) if rule.ip_protocol == "-1"

covers_port(rule, port) if {
	rule.from_port <= port
	rule.to_port >= port
}

rule_cidrs(rule) := {c | some c in rule.cidr_blocks} | {c | some c in rule.ipv6_cidr_blocks}

# 1a. Inline ingress on aws_security_group
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_security_group"
	writes(rc)
	some rule in rc.change.after.ingress
	some cidr in rule_cidrs(rule)
	cidr in world_cidrs
	some port in sensitive_ports
	covers_port(rule, port)
	msg := sprintf("%s exposes port %d to %s", [rc.address, port, cidr])
}

# 1b. aws_security_group_rule (type = ingress)
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_security_group_rule"
	writes(rc)
	rule := rc.change.after
	rule.type == "ingress"
	some cidr in rule_cidrs(rule)
	cidr in world_cidrs
	some port in sensitive_ports
	covers_port(rule, port)
	msg := sprintf("%s exposes port %d to %s", [rc.address, port, cidr])
}

# 1c. aws_vpc_security_group_ingress_rule (one CIDR per resource)
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_vpc_security_group_ingress_rule"
	writes(rc)
	rule := rc.change.after
	some cidr in {rule.cidr_ipv4, rule.cidr_ipv6}
	cidr in world_cidrs
	some port in sensitive_ports
	covers_port(rule, port)
	msg := sprintf("%s exposes port %d to %s", [rc.address, port, cidr])
}

# 2. Public S3 ACLs
deny contains msg if {
	some rc in input.resource_changes
	rc.type in {"aws_s3_bucket", "aws_s3_bucket_acl"}
	writes(rc)
	rc.change.after.acl in {"public-read", "public-read-write", "authenticated-read"}
	msg := sprintf("%s uses public ACL %q", [rc.address, rc.change.after.acl])
}

# 3. Deleting a bucket (including replace = delete + create)
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	"delete" in rc.change.actions
	msg := sprintf("plan deletes S3 bucket %s (manual approval required)", [rc.address])
}

# 4. Removing bucket encryption configuration
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_server_side_encryption_configuration"
	rc.change.actions == ["delete"]
	msg := sprintf("plan removes S3 encryption configuration %s", [rc.address])
}

# 5. Publicly accessible RDS
deny contains msg if {
	some rc in input.resource_changes
	rc.type in {"aws_db_instance", "aws_rds_cluster_instance"}
	writes(rc)
	rc.change.after.publicly_accessible == true
	msg := sprintf("%s is publicly accessible", [rc.address])
}
