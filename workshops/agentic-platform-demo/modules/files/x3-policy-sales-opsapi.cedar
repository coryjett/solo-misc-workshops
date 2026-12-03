// X3: who may call tools on /cedar/mcp. The x3-cedar service reads this from ConfigMap x3-cedar-policy.
// Request: principal User::"<username>" in Group::"<each group>", action Action::"call_tool",
// resource Tool::"<tool name>" with .server ("records", "inventory", "opsapi"), context.args = the tool arguments.
// Cedar denies by default, and any matching forbid overrides every permit.

@id("engineering-may-call-tools")
permit (principal in Group::"team-engineering", action == Action::"call_tool", resource);

@id("admins-may-call-tools")
permit (principal in Group::"are-admins", action == Action::"call_tool", resource);

@id("sales-may-call-opsapi")
permit (principal in Group::"team-sales", action == Action::"call_tool", resource)
when { resource.server == "opsapi" };

@id("restricted-customer")
forbid (principal, action == Action::"call_tool", resource)
when { context.args has customer_id && context.args.customer_id == "C-1002" };
