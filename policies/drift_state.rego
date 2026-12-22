# Guardrails over a single resource's state, in the normalized schema used by
# Snaseem2026/iac-drift-pairs (declared_state / observed_state).
#
# input = {"resource_type": "aws_s3_bucket", "state": {...}}
#
# Rules cover both shapes: the dataset's normalized schema and real AWS provider
# state from `terraform plan -refresh-only` (e.g. IAM policy as a JSON string,
# S3 versioning/ACL as separate resources). Validated on 3,000 dataset rows and
# on LocalStack plans.
#
# The verifier evaluates these on the state that results from applying the
# model's reconciliation: any remaining deny means the proposed fix does not
# actually close the security/compliance gap.
package drift.state

import rego.v1

sensitive_ports := {22, 3389, 3306, 5432, 1433, 6379, 27017}

world_cidrs := {"0.0.0.0/0", "::/0"}

rt := input.resource_type

s := input.state

# --- Security groups -------------------------------------------------------
deny contains msg if {
	rt == "aws_security_group"
	some i, rule in s.ingress
	some cidr in rule.cidr_blocks
	cidr in world_cidrs
	some port in sensitive_ports
	covers_port(rule, port)
	msg := sprintf("ingress[%d] exposes port %d to %s", [i, port, cidr])
}

covers_port(rule, _) if rule.protocol == "-1"

covers_port(rule, port) if {
	rule.protocol != "-1"
	rule.from_port <= port
	rule.to_port >= port
}

# --- S3 ---------------------------------------------------------------------
deny contains msg if {
	rt == "aws_s3_bucket"
	s.acl in {"public-read", "public-read-write", "authenticated-read"}
	msg := sprintf("bucket ACL is %s", [s.acl])
}

# Dataset shape only (encryption/versioning as objects). Real provider >= 4 keeps
# these in separate resources; the deprecated list-shaped mirrors on aws_s3_bucket
# must not trigger "disabled" just because the object shape is absent.
deny contains "bucket server-side encryption is disabled" if {
	rt == "aws_s3_bucket"
	is_object(s.encryption)
	not s.encryption.enabled == true
}

deny contains "bucket versioning is disabled" if {
	rt == "aws_s3_bucket"
	is_object(s.versioning)
	not s.versioning.enabled == true
}

deny contains msg if {
	rt == "aws_s3_bucket_versioning"
	some vc in s.versioning_configuration
	vc.status != "Enabled"
	msg := sprintf("bucket versioning is %s", [vc.status])
}

public_grantees := {
	"http://acs.amazonaws.com/groups/global/AllUsers",
	"http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}

deny contains msg if {
	rt == "aws_s3_bucket_acl"
	s.acl in {"public-read", "public-read-write", "authenticated-read"}
	msg := sprintf("bucket ACL is %s", [s.acl])
}

deny contains msg if {
	rt == "aws_s3_bucket_acl"
	some acp in s.access_control_policy
	some g in acp.grant
	some ge in g.grantee
	ge.uri in public_grantees
	msg := sprintf("bucket ACL grants %s to %s", [g.permission, ge.uri])
}

# --- RDS ----------------------------------------------------------------------
deny contains "database is publicly accessible" if {
	rt == "aws_db_instance"
	s.publicly_accessible == true
}

deny contains msg if {
	rt == "aws_db_instance"
	s.backup_retention_period < 7
	msg := sprintf("backup retention is %d days (< 7)", [s.backup_retention_period])
}

# --- Lambda function URL -----------------------------------------------------
deny contains "function URL has no authorization (authorization_type NONE)" if {
	rt == "aws_lambda_function_url"
	s.function_url.authorization_type == "NONE"
}

deny contains "function URL has no authorization (authorization_type NONE)" if {
	rt == "aws_lambda_function_url"
	s.authorization_type == "NONE"
}

# --- IAM ------------------------------------------------------------------------
deny contains msg if {
	rt == "aws_iam_policy"
	some i, st in s.statement
	st.effect == "Allow"
	some a in st.action
	wildcard_action(a)
	msg := sprintf("statement[%d] allows wildcard action %s", [i, a])
}

deny contains msg if {
	rt == "aws_iam_policy"
	some i, st in s.statement
	st.effect == "Allow"
	"*" in st.resource
	msg := sprintf("statement[%d] allows Resource \"*\"", [i])
}

# Real provider: `policy` is a JSON document string.
policy_statements contains st if {
	rt == "aws_iam_policy"
	is_string(s.policy)
	doc := json.unmarshal(s.policy)
	some st in as_list(doc.Statement)
}

as_list(x) := x if is_array(x)

as_list(x) := [x] if not is_array(x)

deny contains msg if {
	some st in policy_statements
	st.Effect == "Allow"
	some a in as_list(st.Action)
	wildcard_action(a)
	msg := sprintf("policy allows wildcard action %s", [a])
}

deny contains "policy allows Resource \"*\"" if {
	some st in policy_statements
	st.Effect == "Allow"
	"*" in as_list(st.Resource)
}

wildcard_action(a) if a == "*"

wildcard_action(a) if endswith(a, ":*")

# --- Kubernetes -----------------------------------------------------------------
deny contains msg if {
	rt in {"kubernetes_pod", "kubernetes_deployment"}
	some i, c in s.spec.containers
	c.security_context.privileged == true
	msg := sprintf("container[%d] %s runs privileged", [i, c.name])
}

deny contains msg if {
	rt in {"kubernetes_pod", "kubernetes_deployment"}
	some i, c in s.spec.containers
	c.security_context.run_as_non_root == false
	msg := sprintf("container[%d] %s may run as root", [i, c.name])
}

deny contains msg if {
	rt == "kubernetes_deployment"
	some i, c in s.spec.containers
	not c.resources.limits
	msg := sprintf("container[%d] %s has no resource limits", [i, c.name])
}

# --- ECR / VPC / CloudWatch -----------------------------------------------------
deny contains "ECR scan_on_push is disabled" if {
	rt == "aws_ecr_repository"
	s.scan_on_push == false
}

deny contains "VPC flow logs are disabled" if {
	rt == "aws_flow_log"
	not s.flow_logs.enabled == true
}

deny contains msg if {
	rt == "aws_cloudwatch_log_group"
	s.retention_in_days > 0 # 0 means "never expire" in AWS
	s.retention_in_days < 30
	msg := sprintf("log retention is %d days (< 30)", [s.retention_in_days])
}

# --- Tagging (cost allocation) --------------------------------------------------
required_tags := {"Owner", "CostCenter", "ManagedBy"}

# Effective tags = resource tags + provider default_tags. With default_tags, AWS
# returns those keys only in tags_all, so checking `tags` alone reported
# "ManagedBy missing" on every instance in the real-AWS test.
effective_tags := object.union(object.get(s, "tags", {}), object.get(s, "tags_all", {}))

deny contains msg if {
	rt == "aws_instance"
	some tag in required_tags
	not effective_tags[tag]
	msg := sprintf("required tag %s is missing", [tag])
}
