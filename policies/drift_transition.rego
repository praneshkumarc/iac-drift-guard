# Known-benign drift TRANSITIONS (declared -> observed).
#
# input = {"resource_type": "...", "declared": {...}, "observed": {...}}
#
# Every training example is harmful drift, so the model rates any change as at
# least medium (it called "enable VPC DNS hostnames" medium/security). These
# rules positively identify changes that weaken nothing. The verifier lowers
# severity to "low" only when EVERY drifted top-level attribute is listed here
# AND the live state has no policy violation. Absence of a rule never lowers
# severity: widened egress or an encryption downgrade have no state policy, yet
# stay as rated.
package drift.transition

import rego.v1

rt := input.resource_type

d := input.declared

o := input.observed

# benign contains {"attr": <top-level attribute>, "reason": <text>}

# Longer log retention (or 0 = never expire) keeps more evidence, not less.
benign contains {"attr": "retention_in_days", "reason": "log retention increased"} if {
	rt == "aws_cloudwatch_log_group"
	d.retention_in_days > 0
	o.retention_in_days > d.retention_in_days
}

benign contains {"attr": "retention_in_days", "reason": "log retention set to never expire"} if {
	rt == "aws_cloudwatch_log_group"
	d.retention_in_days > 0
	o.retention_in_days == 0
}

# VPC DNS resolution settings expose nothing.
benign contains {"attr": attr, "reason": sprintf("%s changed (DNS setting, no exposure)", [attr])} if {
	rt == "aws_vpc"
	some attr in {"enable_dns_hostnames", "enable_dns_support"}
	d[attr] != o[attr]
}

# Tags only ADDED: every declared tag still present with the same value.
benign contains {"attr": attr, "reason": "tags only added"} if {
	some attr in {"tags", "tags_all"}
	is_object(o[attr])
	every k, v in object.get(d, attr, {}) {
		o[attr][k] == v
	}
	count(o[attr]) > count(object.get(d, attr, {}))
}

# Free-text description.
benign contains {"attr": "description", "reason": "description text changed"} if {
	d.description != o.description
}

# Versioning turned ON (more protective than declared).
benign contains {"attr": "versioning_configuration", "reason": "versioning enabled"} if {
	rt == "aws_s3_bucket_versioning"
	some vc in o.versioning_configuration
	vc.status == "Enabled"
}
