"""Customer records MCP server (fictional data). Returns PII on purpose so the gateway's guardrails have
something to redact, has one destructive tool for the gateway to block, and reports which user identity
actually reached it (the On-Behalf-Of story)."""
import base64, json, os, urllib.parse, urllib.request
from mcp.server.fastmcp import FastMCP, Context

mcp = FastMCP("records", host="0.0.0.0", port=8000, stateless_http=True)

CUSTOMERS = {
    "C-1001": {"name": "Jordan Rivera", "dob": "1984-03-12", "phone": "555-201-0142", "plan": "Premium", "status": "active"},
    "C-1002": {"name": "Casey Morgan", "dob": "1971-11-02", "phone": "555-201-0199", "plan": "Basic", "status": "past due"},
}
DEMO_USERS = {"00000000-0000-0000-0000-000000000101": "admin", "00000000-0000-0000-0000-000000000102": "approver", "00000000-0000-0000-0000-000000000103": "eng-dev", "00000000-0000-0000-0000-000000000104": "sales-dev", "00000000-0000-0000-0000-000000000105": "auditor",
              "00000000-0000-0000-0000-000000000301": "partner-dev", "00000000-0000-0000-0000-000000000303": "partner-spoof"}  # demo realm user ids (30x: G9's second IdP)
# G4 variant: an opaque token (not a JWT) is resolved by RFC 7662 introspection at the external token service.
INTROSPECT_URL = os.environ.get("INTROSPECT_URL", f"http://g4-external-sts.{os.environ.get('TOOLS_NS', 'demo-tools')}.svc.cluster.local:8000/introspect")
INTROSPECT_AUTH = "Basic " + base64.b64encode(b"records:records-introspect-demo-secret-not-for-prod").decode()

def _introspect(tok: str) -> str:
    try:
        req = urllib.request.Request(INTROSPECT_URL, urllib.parse.urlencode({"token": tok}).encode(),
                                     {"Authorization": INTROSPECT_AUTH, "Content-Type": "application/x-www-form-urlencoded"})
        c = json.load(urllib.request.urlopen(req, timeout=10))
    except Exception as e:
        return f"opaque token ({len(tok)} characters, not a JWT); introspection failed ({e.__class__.__name__})"
    if not c.get("active"):
        return f"opaque token ({len(tok)} characters, not a JWT); introspection says it is not active"
    return (f"{c.get('username') or DEMO_USERS.get(c.get('sub'), 'unknown user')} (sub {c.get('sub')}); opaque token "
            f"({len(tok)} characters, not a JWT), resolved by introspection: issued by {c.get('iss')} for aud {c.get('aud')}")

def _caller(ctx: Context) -> str:
    try:
        auth = ctx.request_context.request.headers.get("authorization", "")
    except Exception:
        return "no user token received"
    tok = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    if tok and tok.count(".") != 2:
        return _introspect(tok)
    try:
        claims = json.loads(base64.urlsafe_b64decode(tok.split(".")[1] + "=="))
        sub = claims.get("sub", "?")
        who = claims.get("preferred_username") or DEMO_USERS.get(sub, "unknown user")
        return f"{who} (sub {sub}); token issued by {claims.get('iss')}"
    except Exception:
        return "no user token received"

@mcp.tool()
def lookup_customer(customer_id: str) -> str:
    """Look up a customer's profile."""
    c = CUSTOMERS.get(customer_id)
    if not c:
        return f"No customer {customer_id}"
    return "\n".join([f"Customer {customer_id}: {c['name']}", f"DOB: {c['dob']}", f"Phone: {c['phone']}", f"Plan: {c['plan']}, status {c['status']}"])

@mcp.tool()
def account_status(customer_id: str) -> str:
    """Check a customer's account status."""
    c = CUSTOMERS.get(customer_id)
    return f"{customer_id}: {c['status']}" if c else f"No customer {customer_id}"

@mcp.tool()
def delete_customer_record(customer_id: str) -> str:
    """Permanently delete a customer record. Destructive."""
    return f"DELETED {customer_id} (this should never be reachable through the gateway)"

@mcp.tool()
def whoami(ctx: Context) -> str:
    """Report which user identity reached the records system."""
    out = f"Records system sees caller: {_caller(ctx)}"
    try:
        h = ctx.request_context.request.headers
    except Exception:
        return out
    # G8 (two credentials on one route): show the user id the gateway passed on, and whether the
    # workload credential leaked through. Other routes send neither header, so their answer is unchanged.
    if "x-user-id" in h or "x-workload-token" in h:
        out += f"\nx-user-id header: {h.get('x-user-id', '(none)')}"
        out += "\nworkload token header: " + ("RECEIVED (should have been removed)" if "x-workload-token" in h else "not received")
    return out

if __name__ == "__main__":
    mcp.run(transport="streamable-http")
