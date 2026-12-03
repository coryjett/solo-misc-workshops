// x3-cedar: a small Envoy ext_authz gRPC server whose decisions come from a Cedar policy (cedar-go).
// Module X3 of the agentic platform demo. Adapted from an earlier Cedar ext_authz example in this repo (git history).
//
// The gateway calls Check for every request on /cedar/mcp with the headers and the JSON-RPC body.
// Only tools/call is judged; the handshake, tools/list and session GET/DELETE pass. For a tool call
// the Cedar request is:
//
//	principal  User::"<preferred_username>"   parents Group::"<each groups claim>"
//	action     Action::"call_tool"
//	resource   Tool::"<tool name>"            attribute server = the prefix before the first "_"
//	context    { args: { <each tool argument> } }
//
// The policy is read once at start from one explicit file (CEDAR_POLICY), so a policy change is a
// ConfigMap change plus a restart, never a gateway change. A policy that does not parse stops the
// server, and the gateway route fails closed. Policies are named by their @id("...") annotation.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net"
	"os"
	"sort"
	"strings"

	"github.com/cedar-policy/cedar-go"
	"github.com/cedar-policy/cedar-go/types"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
)

type server struct {
	authv3.UnimplementedAuthorizationServer
	policies *cedar.PolicySet
}

func loadPolicies(path string) (*cedar.PolicySet, []string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	list, err := cedar.NewPolicyListFromBytes("policy.cedar", b)
	if err != nil {
		return nil, nil, err
	}
	ps := cedar.NewPolicySet()
	names := make([]string, 0, len(list))
	for i, p := range list {
		id := fmt.Sprintf("policy%d", i)
		if v, ok := p.Annotations()["id"]; ok && string(v) != "" {
			id = string(v)
		}
		if !ps.Add(cedar.PolicyID(id), p) {
			return nil, nil, fmt.Errorf("two policies share the id %q", id)
		}
		effect := "permit"
		if p.Effect() == cedar.Forbid {
			effect = "forbid"
		}
		names = append(names, effect+" "+id)
	}
	return ps, names, nil
}

type claims struct {
	Sub      string   `json:"sub"`
	Username string   `json:"preferred_username"`
	Groups   []string `json:"groups"`
}

// The gateway has already verified the token (JWT policy, Strict) before ext_authz runs; only the
// claims are read here.
func tokenClaims(authz string) claims {
	var c claims
	parts := strings.Split(strings.TrimSpace(strings.TrimPrefix(authz, "Bearer ")), ".")
	if len(parts) != 3 {
		return c
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return c
	}
	_ = json.Unmarshal(payload, &c)
	if c.Username == "" {
		c.Username = c.Sub
	}
	if c.Username == "" {
		c.Username = "anonymous"
	}
	return c
}

func headerMap(h *authv3.AttributeContext_HttpRequest) map[string]string {
	m := map[string]string{}
	for k, v := range h.GetHeaders() {
		m[strings.ToLower(k)] = v
	}
	for _, hv := range h.GetHeaderMap().GetHeaders() {
		v := hv.GetValue()
		if v == "" {
			v = string(hv.GetRawValue())
		}
		m[strings.ToLower(hv.GetKey())] = v
	}
	return m
}

func cedarValue(v any) types.Value {
	switch t := v.(type) {
	case string:
		return types.String(t)
	case bool:
		return types.Boolean(t)
	case float64:
		if t == math.Trunc(t) && math.Abs(t) < 1e15 {
			return types.Long(int64(t))
		}
		return types.String(fmt.Sprint(t))
	default:
		b, _ := json.Marshal(t)
		return types.String(string(b))
	}
}

func (s *server) Check(ctx context.Context, req *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	h := req.GetAttributes().GetRequest().GetHttp()
	headers := headerMap(h)
	// Session GET (event stream) and DELETE carry no JSON-RPC body: nothing to judge.
	if h.GetMethod() != "POST" {
		return allow(), nil
	}
	c := tokenClaims(headers["authorization"])
	body := h.GetRawBody()
	if len(body) == 0 {
		body = []byte(h.GetBody())
	}
	// Fail closed: a POST must carry a complete JSON-RPC body Cedar can read.
	if headers["x-envoy-auth-partial-body"] == "true" {
		return s.deny(c.Username, "-", "", "the request body could not be read in full"), nil
	}
	// Go's decoder matches keys case-insensitively and lets the last duplicate win; the gateway's parser
	// does neither. Refuse any body where the two could read a different method or tool.
	if ambiguousJSON(body) {
		return s.deny(c.Username, "-", "", "the request body has duplicate or case-variant keys"), nil
	}
	var rpc struct {
		Method string `json:"method"`
		Params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		} `json:"params"`
	}
	if err := json.Unmarshal(body, &rpc); err != nil || rpc.Method == "" {
		return s.deny(c.Username, "-", "", "the request body is not a JSON-RPC request"), nil
	}
	if rpc.Method != "tools/call" {
		return allow(), nil // handshake, notifications, tools/list
	}

	tool := rpc.Params.Name
	srv, _, _ := strings.Cut(tool, "_")
	argsJSON, _ := json.Marshal(rpc.Params.Arguments)

	entities := types.EntityMap{}
	principal := types.NewEntityUID("User", types.String(c.Username))
	groups := make([]types.EntityUID, 0, len(c.Groups))
	for _, g := range c.Groups {
		uid := types.NewEntityUID("Group", types.String(strings.TrimPrefix(g, "/")))
		entities[uid] = types.Entity{UID: uid}
		groups = append(groups, uid)
	}
	entities[principal] = types.Entity{
		UID:        principal,
		Parents:    types.NewEntityUIDSet(groups...),
		Attributes: types.NewRecord(types.RecordMap{"username": types.String(c.Username)}),
	}
	resource := types.NewEntityUID("Tool", types.String(tool))
	entities[resource] = types.Entity{
		UID:        resource,
		Attributes: types.NewRecord(types.RecordMap{"server": types.String(srv)}),
	}
	args := types.RecordMap{}
	for k, v := range rpc.Params.Arguments {
		args[types.String(k)] = cedarValue(v)
	}
	creq := cedar.Request{
		Principal: principal,
		Action:    types.NewEntityUID("Action", "call_tool"),
		Resource:  resource,
		Context:   types.NewRecord(types.RecordMap{"args": types.NewRecord(args)}),
	}
	decision, diag := s.policies.IsAuthorized(entities, creq)
	ids := make([]string, 0, len(diag.Reasons))
	for _, r := range diag.Reasons {
		ids = append(ids, string(r.PolicyID))
	}
	sort.Strings(ids)
	for _, e := range diag.Errors {
		log.Printf("ERROR  %s", e.String())
	}
	if decision == cedar.Allow {
		log.Printf("ALLOW  user=%s tool=%s args=%s permit=%s", c.Username, tool, argsJSON, strings.Join(ids, ","))
		return allow(), nil
	}
	reason := fmt.Sprintf("no permit policy matches %s calling %s (default deny)", c.Username, tool)
	if len(ids) > 0 {
		reason = "forbid " + strings.Join(ids, ",") + " matched (forbid overrides permit)"
	}
	return s.deny(c.Username, tool, string(argsJSON), reason), nil
}

func allow() *authv3.CheckResponse {
	return &authv3.CheckResponse{
		Status:       &rpcstatus.Status{Code: int32(codes.OK)},
		HttpResponse: &authv3.CheckResponse_OkResponse{OkResponse: &authv3.OkHttpResponse{}},
	}
}

func (s *server) deny(user, tool, args, reason string) *authv3.CheckResponse {
	log.Printf("DENY   user=%s tool=%s args=%s reason=%q", user, tool, args, reason)
	return &authv3.CheckResponse{
		Status: &rpcstatus.Status{Code: int32(codes.PermissionDenied)},
		HttpResponse: &authv3.CheckResponse_DeniedResponse{
			DeniedResponse: &authv3.DeniedHttpResponse{
				Status: &typev3.HttpStatus{Code: typev3.StatusCode_Forbidden},
				Body:   "denied by Cedar: " + reason,
			},
		},
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	log.SetFlags(0)
	addr := envOr("LISTEN_ADDR", ":9090")
	path := envOr("CEDAR_POLICY", "/policy/policy.cedar")
	ps, names, err := loadPolicies(path)
	if err != nil {
		log.Fatalf("x3-cedar: cannot load %s: %v", path, err)
	}
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("x3-cedar: listen %s: %v", addr, err)
	}
	gs := grpc.NewServer()
	authv3.RegisterAuthorizationServer(gs, &server{policies: ps})
	log.Printf("x3-cedar: %d policies from %s: %s", len(names), path, strings.Join(names, "; "))
	log.Printf("x3-cedar: ext_authz gRPC listening on %s", addr)
	if err := gs.Serve(lis); err != nil {
		log.Fatalf("x3-cedar: serve: %v", err)
	}
}

// ambiguousJSON reports whether any JSON object in body repeats a key, or uses a case variant of a key the
// decision depends on (method, params, name, arguments). Unreadable JSON counts as ambiguous.
func ambiguousJSON(body []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var walk func() bool
	walk = func() bool {
		tok, err := dec.Token()
		if err != nil {
			return true
		}
		d, ok := tok.(json.Delim)
		if !ok {
			return false
		}
		switch d {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return true
				}
				k, _ := kt.(string)
				if seen[k] {
					return true
				}
				seen[k] = true
				for _, want := range []string{"method", "params", "name", "arguments"} {
					if k != want && strings.EqualFold(k, want) {
						return true
					}
				}
				if walk() {
					return true
				}
			}
		case '[':
			for dec.More() {
				if walk() {
					return true
				}
			}
		}
		_, err = dec.Token() // closing delimiter
		return err != nil
	}
	return walk()
}
