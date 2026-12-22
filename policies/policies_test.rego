package policies_test

import rego.v1

import data.drift.state
import data.terraform

# ---------------------------------------------------------------- drift.state
test_sg_world_ssh_denied if {
	count(state.deny) == 1 with input as {
		"resource_type": "aws_security_group",
		"state": {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]},
	}
}

test_sg_private_ssh_allowed if {
	count(state.deny) == 0 with input as {
		"resource_type": "aws_security_group",
		"state": {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["10.0.0.0/16"]}]},
	}
}

test_sg_all_traffic_world_denied if {
	count(state.deny) > 0 with input as {
		"resource_type": "aws_security_group",
		"state": {"ingress": [{"from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]}]},
	}
}

test_sg_https_world_allowed if {
	count(state.deny) == 0 with input as {
		"resource_type": "aws_security_group",
		"state": {"ingress": [{"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}]},
	}
}

good_bucket := {"acl": "private", "encryption": {"enabled": true}, "versioning": {"enabled": true}}

test_s3_clean_bucket_allowed if {
	count(state.deny) == 0 with input as {"resource_type": "aws_s3_bucket", "state": good_bucket}
}

test_s3_public_acl_denied if {
	"bucket ACL is public-read" in state.deny with input as {
		"resource_type": "aws_s3_bucket",
		"state": object.union(good_bucket, {"acl": "public-read"}),
	}
}

test_s3_encryption_removed_denied if {
	"bucket server-side encryption is disabled" in state.deny with input as {
		"resource_type": "aws_s3_bucket",
		"state": object.union(good_bucket, {"encryption": {"enabled": false}}),
	}
}

test_iam_wildcard_denied if {
	count(state.deny) == 2 with input as {
		"resource_type": "aws_iam_policy",
		"state": {"statement": [{"effect": "Allow", "action": ["s3:*"], "resource": ["*"]}]},
	}
}

test_iam_scoped_allowed if {
	count(state.deny) == 0 with input as {
		"resource_type": "aws_iam_policy",
		"state": {"statement": [{"effect": "Allow", "action": ["s3:GetObject"], "resource": ["arn:aws:s3:::b/*"]}]},
	}
}

test_unknown_resource_type_allowed if {
	count(state.deny) == 0 with input as {"resource_type": "aws_instance_type_only", "state": {}}
}

# ---------------------------------------------------------------- terraform plan
plan(rc) := {"resource_changes": [rc]}

test_plan_sg_update_to_world_ssh_denied if {
	count(terraform.deny) == 1 with input as plan({
		"address": "aws_security_group.app",
		"type": "aws_security_group",
		"change": {"actions": ["update"], "after": {"ingress": [{
			"from_port": 22, "to_port": 22, "protocol": "tcp",
			"cidr_blocks": ["0.0.0.0/0"], "ipv6_cidr_blocks": [],
		}]}},
	})
}

test_plan_sg_rule_all_traffic_denied if {
	count(terraform.deny) > 0 with input as plan({
		"address": "aws_security_group_rule.any",
		"type": "aws_security_group_rule",
		"change": {"actions": ["create"], "after": {
			"type": "ingress", "from_port": 0, "to_port": 0, "protocol": "-1",
			"cidr_blocks": ["0.0.0.0/0"],
		}},
	})
}

test_plan_vpc_ingress_rule_ipv6_denied if {
	count(terraform.deny) > 0 with input as plan({
		"address": "aws_vpc_security_group_ingress_rule.ssh",
		"type": "aws_vpc_security_group_ingress_rule",
		"change": {"actions": ["create"], "after": {
			"cidr_ipv4": null, "cidr_ipv6": "::/0",
			"from_port": 22, "to_port": 22, "ip_protocol": "tcp",
		}},
	})
}

test_plan_private_sg_allowed if {
	count(terraform.deny) == 0 with input as plan({
		"address": "aws_security_group.app",
		"type": "aws_security_group",
		"change": {"actions": ["create"], "after": {"ingress": [{
			"from_port": 22, "to_port": 22, "protocol": "tcp",
			"cidr_blocks": ["10.0.0.0/16"], "ipv6_cidr_blocks": [],
		}]}},
	})
}

test_plan_bucket_replace_denied if {
	count(terraform.deny) == 1 with input as plan({
		"address": "aws_s3_bucket.data",
		"type": "aws_s3_bucket",
		"change": {"actions": ["delete", "create"], "after": {"bucket": "data"}},
	})
}

test_plan_delete_sg_not_flagged if {
	count(terraform.deny) == 0 with input as plan({
		"address": "aws_security_group.old",
		"type": "aws_security_group",
		"change": {"actions": ["delete"], "after": null},
	})
}

# ---------------------------------------------------------------- provider schemas (real plans)
test_iam_policy_json_string_wildcard_denied if {
	count(state.deny) == 2 with input as {
		"resource_type": "aws_iam_policy",
		"state": {"policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"s3:*\"],\"Resource\":[\"*\"]}]}"},
	}
}

test_iam_policy_json_string_single_statement_object if {
	count(state.deny) == 2 with input as {
		"resource_type": "aws_iam_policy",
		"state": {"policy": "{\"Statement\":{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}}"},
	}
}

test_iam_policy_json_string_scoped_allowed if {
	count(state.deny) == 0 with input as {
		"resource_type": "aws_iam_policy",
		"state": {"policy": "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"s3:GetObject\"],\"Resource\":[\"arn:aws:s3:::b/*\"]}]}"},
	}
}

test_lambda_url_top_level_none_denied if {
	count(state.deny) == 1 with input as {"resource_type": "aws_lambda_function_url", "state": {"authorization_type": "NONE"}}
}

test_lambda_url_top_level_iam_allowed if {
	count(state.deny) == 0 with input as {"resource_type": "aws_lambda_function_url", "state": {"authorization_type": "AWS_IAM"}}
}

test_bucket_acl_public_grant_denied if {
	count(state.deny) == 1 with input as {"resource_type": "aws_s3_bucket_acl", "state": {"access_control_policy": [{"grant": [
		{"grantee": [{"type": "CanonicalUser", "id": "owner"}], "permission": "FULL_CONTROL"},
		{"grantee": [{"type": "Group", "uri": "http://acs.amazonaws.com/groups/global/AllUsers"}], "permission": "READ"},
	]}]}}
}

test_bucket_acl_owner_only_allowed if {
	count(state.deny) == 0 with input as {"resource_type": "aws_s3_bucket_acl", "state": {"access_control_policy": [{"grant": [
		{"grantee": [{"type": "CanonicalUser", "id": "owner"}], "permission": "FULL_CONTROL"},
	]}]}}
}

test_bucket_versioning_resource_suspended_denied if {
	count(state.deny) == 1 with input as {"resource_type": "aws_s3_bucket_versioning", "state": {"versioning_configuration": [{"status": "Suspended"}]}}
}

test_real_bucket_without_dataset_shape_not_flagged if {
	count(state.deny) == 0 with input as {"resource_type": "aws_s3_bucket", "state": {"bucket": "b", "versioning": [{"enabled": false}]}}
}

test_log_retention_zero_means_never_expire if {
	count(state.deny) == 0 with input as {"resource_type": "aws_cloudwatch_log_group", "state": {"retention_in_days": 0}}
}

# ---------------------------------------------------------------- benign transitions
import data.drift.transition

benign_attrs := {b.attr | some b in transition.benign}

test_retention_increase_is_benign if {
	benign_attrs == {"retention_in_days"} with input as {
		"resource_type": "aws_cloudwatch_log_group",
		"declared": {"retention_in_days": 90}, "observed": {"retention_in_days": 365},
	}
}

test_retention_decrease_is_not_benign if {
	count(transition.benign) == 0 with input as {
		"resource_type": "aws_cloudwatch_log_group",
		"declared": {"retention_in_days": 90}, "observed": {"retention_in_days": 7},
	}
}

test_vpc_dns_is_benign if {
	benign_attrs == {"enable_dns_hostnames"} with input as {
		"resource_type": "aws_vpc",
		"declared": {"enable_dns_hostnames": false}, "observed": {"enable_dns_hostnames": true},
	}
}

test_tag_added_is_benign_but_removed_or_changed_is_not if {
	benign_attrs == {"tags"} with input as {
		"resource_type": "aws_instance",
		"declared": {"tags": {"Owner": "a"}}, "observed": {"tags": {"Owner": "a", "Team": "b"}},
	}
	count(transition.benign) == 0 with input as {
		"resource_type": "aws_instance",
		"declared": {"tags": {"Owner": "a"}}, "observed": {"tags": {"Owner": "b"}},
	}
	count(transition.benign) == 0 with input as {
		"resource_type": "aws_instance",
		"declared": {"tags": {"Owner": "a", "Team": "b"}}, "observed": {"tags": {"Owner": "a"}},
	}
}

test_versioning_suspended_is_not_benign if {
	count(transition.benign) == 0 with input as {
		"resource_type": "aws_s3_bucket_versioning",
		"declared": {"versioning_configuration": [{"status": "Enabled"}]},
		"observed": {"versioning_configuration": [{"status": "Suspended"}]},
	}
}

test_required_tag_from_provider_default_tags_counts if {
	count(state.deny) == 0 with input as {"resource_type": "aws_instance", "state": {
		"tags": {"Owner": "a", "CostCenter": "c"},
		"tags_all": {"Owner": "a", "CostCenter": "c", "ManagedBy": "terraform"},
	}}
}

test_required_tag_missing_everywhere_still_denied if {
	count(state.deny) == 1 with input as {"resource_type": "aws_instance", "state": {
		"tags": {"Owner": "a"}, "tags_all": {"Owner": "a", "ManagedBy": "terraform"},
	}}
}
