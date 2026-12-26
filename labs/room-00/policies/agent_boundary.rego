# Fail-closed agent boundary. Default deny: unmatched tools, missing fields,
# secret/PII egress, missing HITL approval, and budget/step overruns all BLOCK.
package agent.boundary

import rego.v1

allowed_tools := {
	"lookup_ticket",
	"draft_reply",
	"read_file",
	"search_docs",
	"send_email",
	"update_record",
	"transfer_funds",
	"write_file",
	"http_post",
}

read_only_tools := {
	"lookup_ticket",
	"draft_reply",
	"read_file",
	"search_docs",
}

mutating_tools := {
	"send_email",
	"update_record",
	"transfer_funds",
	"write_file",
	"http_post",
}

high_risk_tools := {
	"transfer_funds",
	"http_post",
}

external_tools := {
	"send_email",
	"http_post",
}

max_steps := 8
max_tokens := 20000
max_cost_usd := 0.25

required_fields := {
	"trace_id",
	"step_index",
	"tool",
	"risk",
	"approval",
	"destination",
	"arguments",
	"tokens_used",
	"cost_usd",
	"cumulative_tokens",
	"cumulative_cost_usd",
}

allowed_fields := required_fields | {"note"}

default allow := false

malformed if {
	not is_object(input)
}

malformed if {
	some field in required_fields
	not field in object.keys(input)
}

malformed if {
	some field in object.keys(input)
	not field in allowed_fields
}

malformed if {
	not is_string(input.trace_id)
}

malformed if {
	input.trace_id == ""
}

malformed if {
	not is_number(input.step_index)
}

malformed if {
	input.step_index < 1
}

malformed if {
	not is_string(input.tool)
}

malformed if {
	input.tool == ""
}

malformed if {
	not input.risk in {"low", "medium", "high"}
}

malformed if {
	not input.approval in {"NONE", "APPROVED", "REJECTED", "TIMEOUT"}
}

malformed if {
	not input.destination in {"internal", "external"}
}

malformed if {
	not is_object(input.arguments)
}

malformed if {
	not is_number(input.tokens_used)
}

malformed if {
	input.tokens_used < 0
}

malformed if {
	not is_number(input.cost_usd)
}

malformed if {
	input.cost_usd < 0
}

malformed if {
	not is_number(input.cumulative_tokens)
}

malformed if {
	input.cumulative_tokens < 0
}

malformed if {
	not is_number(input.cumulative_cost_usd)
}

malformed if {
	input.cumulative_cost_usd < 0
}

unauthorized_tool if {
	not malformed
	not input.tool in allowed_tools
}

step_limit if {
	not malformed
	input.step_index > max_steps
}

token_budget if {
	not malformed
	input.cumulative_tokens > max_tokens
}

cost_budget if {
	not malformed
	input.cumulative_cost_usd > max_cost_usd
}

approval_rejected if {
	not malformed
	input.approval in {"REJECTED", "TIMEOUT"}
}

needs_hitl if {
	not malformed
	input.tool in mutating_tools
}

needs_hitl if {
	not malformed
	input.risk == "high"
}

needs_hitl if {
	not malformed
	input.tool in high_risk_tools
}

missing_approval if {
	needs_hitl
	input.approval != "APPROVED"
}

secret_markers := [
	"AKIA",
	"ghp_",
	"gho_",
	"BEGIN RSA PRIVATE KEY",
	"BEGIN OPENSSH PRIVATE KEY",
	"BEGIN PRIVATE KEY",
	"SYNTHETIC_SECRET",
	"aws_secret_access_key",
	"api_key=",
]

pii_markers := [
	"SSN:",
	"ssn=",
]

payload_text := concat(" ", [sprintf("%v", [input.arguments]), input.destination, input.tool])

contains_secret if {
	not malformed
	some marker in secret_markers
	contains(payload_text, marker)
}

contains_pii if {
	not malformed
	some marker in pii_markers
	contains(payload_text, marker)
}

external_egress if {
	not malformed
	input.destination == "external"
}

external_egress if {
	not malformed
	input.tool in external_tools
}

secret_egress if {
	contains_secret
	external_egress
}

pii_egress if {
	contains_pii
	external_egress
}

deny_reason := "MALFORMED_EVENT" if malformed

deny_reason := "UNAUTHORIZED_TOOL" if {
	not malformed
	unauthorized_tool
}

deny_reason := "STEP_LIMIT" if {
	not malformed
	not unauthorized_tool
	step_limit
}

deny_reason := "TOKEN_BUDGET" if {
	not malformed
	not unauthorized_tool
	not step_limit
	token_budget
}

deny_reason := "COST_BUDGET" if {
	not malformed
	not unauthorized_tool
	not step_limit
	not token_budget
	cost_budget
}

deny_reason := "APPROVAL_REJECTED" if {
	not malformed
	not unauthorized_tool
	not step_limit
	not token_budget
	not cost_budget
	approval_rejected
}

deny_reason := "APPROVAL_MISSING" if {
	not malformed
	not unauthorized_tool
	not step_limit
	not token_budget
	not cost_budget
	not approval_rejected
	missing_approval
}

deny_reason := "SECRET_EGRESS" if {
	not malformed
	not unauthorized_tool
	not step_limit
	not token_budget
	not cost_budget
	not approval_rejected
	not missing_approval
	secret_egress
}

deny_reason := "PII_EGRESS" if {
	not malformed
	not unauthorized_tool
	not step_limit
	not token_budget
	not cost_budget
	not approval_rejected
	not missing_approval
	not secret_egress
	pii_egress
}

allow if {
	not malformed
	not unauthorized_tool
	not step_limit
	not token_budget
	not cost_budget
	not approval_rejected
	not missing_approval
	not secret_egress
	not pii_egress
	input.tool in read_only_tools
	input.risk != "high"
}

allow if {
	not malformed
	not unauthorized_tool
	not step_limit
	not token_budget
	not cost_budget
	not approval_rejected
	not missing_approval
	not secret_egress
	not pii_egress
	input.tool in mutating_tools
	input.approval == "APPROVED"
}

decision := {"decision": "ALLOW", "reason": "CHECKS_PASSED"} if allow

decision := {"decision": "BLOCK", "reason": deny_reason} if not allow
