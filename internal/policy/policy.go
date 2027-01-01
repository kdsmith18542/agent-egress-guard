// Package policy loads an egress policy file and decides whether a
// destination may be reached.
//
// The probe prototype reads the same JSON format as
// schemas/egress-policy.schema.json. Loading fails closed: an unknown field,
// a missing required field, a bad regex or a credential reference that is not
// a keychain reference is an error, and no proxy starts.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
)

// SchemaVersion is the only policy schema version this build accepts.
const SchemaVersion = "0.1.0"

// Actions a destination rule or the default can take.
const (
	ActionAllow = "allow"
	ActionDeny  = "deny"
	ActionAsk   = "ask"
)

// Policy mirrors the policy schema.
type Policy struct {
	SchemaVersion string        `json:"schema_version"`
	PolicyID      string        `json:"policy_id"`
	Name          string        `json:"name"`
	Description   string        `json:"description,omitempty"`
	DefaultAction string        `json:"default_action"`
	Destinations  []Destination `json:"destinations"`
	Limits        *Limits       `json:"limits"`
	Redaction     *Redaction    `json:"redaction"`
	Credentials   *Credentials  `json:"credentials,omitempty"`
	Approvals     *Approvals    `json:"approvals,omitempty"`
	Audit         *Audit        `json:"audit"`

	patterns []CompiledPattern
}

// Destination is one host rule.
type Destination struct {
	ID            string `json:"id"`
	Host          string `json:"host"`
	Ports         []int  `json:"ports,omitempty"`
	Scheme        string `json:"scheme,omitempty"`
	Action        string `json:"action"`
	Reason        string `json:"reason,omitempty"`
	CredentialRef string `json:"credential_ref,omitempty"`
}

// Limits are per-session request limits.
type Limits struct {
	MaxRequestsPerMinute int      `json:"max_requests_per_minute"`
	MaxConcurrent        int      `json:"max_concurrent_requests"`
	MaxTotalRequests     int      `json:"max_total_requests"`
	MaxRetriesPerRequest *int     `json:"max_retries_per_request"`
	LoopWindowSeconds    int      `json:"loop_window_seconds"`
	LoopRepeatThreshold  int      `json:"loop_repeat_threshold"`
	MaxSpendUSD          *float64 `json:"max_spend_usd,omitempty"`
}

// Redaction holds outbound secret patterns.
type Redaction struct {
	Enabled  *bool     `json:"enabled"`
	Patterns []Pattern `json:"patterns"`
	Headers  []string  `json:"headers"`
	BodyScan bool      `json:"body_scan,omitempty"`
}

// Pattern is one named secret pattern.
type Pattern struct {
	Name   string `json:"name"`
	Regex  string `json:"regex"`
	Action string `json:"action"`
}

// Credentials lists keychain references. The prototype does not inject them.
type Credentials struct {
	Enabled  *bool        `json:"enabled"`
	Provider string       `json:"provider,omitempty"`
	Entries  []Credential `json:"entries"`
}

// Credential is a reference to a secret held elsewhere, never the secret.
type Credential struct {
	Ref           string `json:"ref"`
	DestinationID string `json:"destination_id"`
	Header        string `json:"header"`
	Prefix        string `json:"prefix,omitempty"`
}

// Approvals configures ask behavior. The prototype has no prompts.
type Approvals struct {
	AskFirstTimePerDestination bool `json:"ask_first_time_per_destination,omitempty"`
	RememberForSession         bool `json:"remember_for_session,omitempty"`
}

// Audit configures the local decision log.
type Audit struct {
	Enabled       *bool  `json:"enabled"`
	BodyMode      string `json:"body_mode"`
	RetentionDays int    `json:"retention_days"`
}

// CompiledPattern is a Pattern with its regex compiled.
type CompiledPattern struct {
	Name   string
	Action string
	Re     *regexp.Regexp
}

var (
	policyIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{2,127}$`)
	destIDRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$`)
	// A credential reference names a keychain entry. Anything else could be a
	// pasted secret, so it is rejected.
	credRefRe = regexp.MustCompile(`^keychain:[A-Za-z0-9._-]{1,64}$`)
)

// Load reads and validates a policy file.
func Load(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	return Parse(data)
}

// Parse decodes and validates policy JSON.
func Parse(data []byte) (*Policy, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("decode policy: %w", err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("decode policy: trailing data after JSON object")
	}
	if err := rejectDuplicateKeys(data); err != nil {
		return nil, fmt.Errorf("decode policy: %w", err)
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// rejectDuplicateKeys walks the JSON tokens so a policy cannot define the
// same key twice and rely on whichever value the decoder happens to keep.
func rejectDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := checkJSONValue(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON object")
	}
	return nil
}

func checkJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return errors.New("object key is not a string")
			}
			if seen[key] {
				return errors.New("duplicate object key")
			}
			seen[key] = true
			if err := checkJSONValue(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("malformed object")
		}
		return nil
	case '[':
		for dec.More() {
			if err := checkJSONValue(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("malformed array")
		}
		return nil
	default:
		return errors.New("unexpected JSON delimiter")
	}
}

func validAction(a string) bool {
	return a == ActionAllow || a == ActionDeny || a == ActionAsk
}

func (p *Policy) validate() error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	if p.SchemaVersion != SchemaVersion {
		add("schema_version must be %q", SchemaVersion)
	}
	if !policyIDRe.MatchString(p.PolicyID) {
		add("policy_id is missing or malformed")
	}
	if p.Name == "" {
		add("name is required")
	}
	if !validAction(p.DefaultAction) {
		add("default_action must be allow, deny or ask")
	}
	if len(p.Destinations) == 0 {
		add("destinations must list at least one rule")
	}
	ids := map[string]bool{}
	for i, d := range p.Destinations {
		where := fmt.Sprintf("destinations[%d]", i)
		if !destIDRe.MatchString(d.ID) {
			add("%s.id is missing or malformed", where)
		} else if ids[d.ID] {
			add("%s.id %q is used twice", where, d.ID)
		}
		ids[d.ID] = true
		if _, err := normalizePattern(d.Host); err != nil {
			add("%s.host: %v", where, err)
		}
		seen := map[int]bool{}
		for _, port := range d.Ports {
			if port < 1 || port > 65535 {
				add("%s.ports: %d is out of range", where, port)
			}
			if seen[port] {
				add("%s.ports: %d is listed twice", where, port)
			}
			seen[port] = true
		}
		if d.Ports != nil && len(d.Ports) == 0 {
			add("%s.ports must not be empty when present", where)
		}
		switch d.Scheme {
		case "", "http", "https", "any":
		default:
			add("%s.scheme must be http, https or any", where)
		}
		if !validAction(d.Action) {
			add("%s.action must be allow, deny or ask", where)
		}
		if d.CredentialRef != "" && !credRefRe.MatchString(d.CredentialRef) {
			add("%s.credential_ref must look like keychain:<name>, never a secret value", where)
		}
	}

	if l := p.Limits; l == nil {
		add("limits is required")
	} else {
		if l.MaxRequestsPerMinute < 1 {
			add("limits.max_requests_per_minute must be at least 1")
		}
		if l.MaxConcurrent < 1 {
			add("limits.max_concurrent_requests must be at least 1")
		}
		if l.MaxTotalRequests < 1 {
			add("limits.max_total_requests must be at least 1")
		}
		if l.MaxRetriesPerRequest == nil || *l.MaxRetriesPerRequest < 0 {
			add("limits.max_retries_per_request is required and must be 0 or more")
		}
		if l.LoopWindowSeconds < 1 {
			add("limits.loop_window_seconds must be at least 1")
		}
		if l.LoopRepeatThreshold < 2 {
			add("limits.loop_repeat_threshold must be at least 2")
		}
		if l.MaxSpendUSD != nil && *l.MaxSpendUSD < 0 {
			add("limits.max_spend_usd must not be negative")
		}
	}

	if r := p.Redaction; r == nil {
		add("redaction is required")
	} else {
		if r.Enabled == nil {
			add("redaction.enabled is required")
		}
		if r.Patterns == nil {
			add("redaction.patterns is required")
		}
		if r.Headers == nil {
			add("redaction.headers is required")
		}
		for i, h := range r.Headers {
			if h == "" {
				add("redaction.headers[%d] is empty", i)
			}
		}
		for i, pat := range r.Patterns {
			where := fmt.Sprintf("redaction.patterns[%d]", i)
			if pat.Name == "" {
				add("%s.name is required", where)
			}
			if pat.Action != "redact" && pat.Action != "block" {
				add("%s.action must be redact or block", where)
			}
			if pat.Regex == "" {
				add("%s.regex is required", where)
				continue
			}
			re, err := regexp.Compile(pat.Regex)
			if err != nil {
				add("%s.regex does not compile: %v", where, err)
				continue
			}
			if re.MatchString("") {
				add("%s.regex matches empty text", where)
				continue
			}
			p.patterns = append(p.patterns, CompiledPattern{Name: pat.Name, Action: pat.Action, Re: re})
		}
	}

	if c := p.Credentials; c != nil {
		if c.Enabled == nil {
			add("credentials.enabled is required")
		}
		switch c.Provider {
		case "", "os_keychain", "none":
		default:
			add("credentials.provider must be os_keychain or none")
		}
		if c.Entries == nil {
			add("credentials.entries is required")
		}
		for i, e := range c.Entries {
			where := fmt.Sprintf("credentials.entries[%d]", i)
			if !credRefRe.MatchString(e.Ref) {
				add("%s.ref must look like keychain:<name>, never a secret value", where)
			}
			if !ids[e.DestinationID] {
				add("%s.destination_id %q names no destination", where, e.DestinationID)
			}
			if e.Header == "" {
				add("%s.header is required", where)
			}
		}
	}

	if a := p.Audit; a == nil {
		add("audit is required")
	} else {
		if a.Enabled == nil {
			add("audit.enabled is required")
		}
		switch a.BodyMode {
		case "none", "redacted", "full":
		default:
			add("audit.body_mode must be none, redacted or full")
		}
		if a.RetentionDays < 1 {
			add("audit.retention_days must be at least 1")
		}
	}

	return errors.Join(errs...)
}

// Patterns returns the compiled secret patterns, or nil when redaction is off.
func (p *Policy) Patterns() []CompiledPattern {
	if p.Redaction == nil || p.Redaction.Enabled == nil || !*p.Redaction.Enabled {
		return nil
	}
	return p.patterns
}

// AuditEnabled reports whether the decision log should be written.
func (p *Policy) AuditEnabled() bool {
	return p.Audit != nil && p.Audit.Enabled != nil && *p.Audit.Enabled
}

// Decision is the outcome of a destination check.
type Decision struct {
	Allowed bool
	// Action is the rule's action: allow, deny or ask. Ask is treated as deny
	// because the prototype has no approval prompt.
	Action string
	// Rule is the destination id, "default", or "invalid-host".
	Rule   string
	Reason string
}

// Decide checks a destination. scheme is "http" for plain requests and
// "https" for CONNECT tunnels.
//
// When several rules match, deny wins over ask, and ask wins over allow, so a
// broad allow can never override a narrower deny.
func (p *Policy) Decide(scheme, host string, port int) Decision {
	h, err := NormalizeHost(host)
	if err != nil {
		return Decision{Action: ActionDeny, Rule: "invalid-host", Reason: err.Error()}
	}
	if port < 1 || port > 65535 {
		return Decision{Action: ActionDeny, Rule: "invalid-host", Reason: "port out of range"}
	}

	var best *Destination
	rank := map[string]int{ActionAllow: 1, ActionAsk: 2, ActionDeny: 3}
	for i := range p.Destinations {
		d := &p.Destinations[i]
		if !d.matches(scheme, h, port) {
			continue
		}
		if best == nil || rank[d.Action] > rank[best.Action] {
			best = d
		}
	}

	if best == nil {
		return finish(p.DefaultAction, "default", "no destination rule matches")
	}
	reason := best.Reason
	if reason == "" {
		reason = "matched destination " + best.ID
	}
	return finish(best.Action, best.ID, reason)
}

func finish(action, rule, reason string) Decision {
	switch action {
	case ActionAllow:
		return Decision{Allowed: true, Action: action, Rule: rule, Reason: reason}
	case ActionAsk:
		return Decision{Action: action, Rule: rule, Reason: reason + "; approval prompts are not in the prototype, so ask is denied"}
	default:
		return Decision{Action: ActionDeny, Rule: rule, Reason: reason}
	}
}

func (d *Destination) matches(scheme, host string, port int) bool {
	switch d.Scheme {
	case "", "any":
	default:
		if d.Scheme != scheme {
			return false
		}
	}
	if len(d.Ports) > 0 {
		ok := false
		for _, p := range d.Ports {
			if p == port {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	pat, err := normalizePattern(d.Host)
	if err != nil {
		return false
	}
	if rest, ok := strings.CutPrefix(pat, "*."); ok {
		// "*.example.com" matches sub.example.com, not example.com itself.
		return strings.HasSuffix(host, "."+rest)
	}
	return host == pat
}

func normalizePattern(pattern string) (string, error) {
	if rest, ok := strings.CutPrefix(pattern, "*."); ok {
		h, err := NormalizeHost(rest)
		if err != nil {
			return "", err
		}
		if net.ParseIP(h) != nil {
			return "", errors.New("wildcards cannot be used with IP addresses")
		}
		if !strings.Contains(h, ".") {
			return "", errors.New("wildcard must cover a domain with at least two labels")
		}
		return "*." + h, nil
	}
	if strings.Contains(pattern, "*") {
		return "", errors.New("only a leading \"*.\" wildcard is supported")
	}
	return NormalizeHost(pattern)
}

// NormalizeHost lowercases a host name, removes a trailing dot and IPv6
// brackets, and rejects anything that is not a plain ASCII host name or IP
// address. Non-ASCII names must be written in punycode (xn--) form.
func NormalizeHost(host string) (string, error) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	if h == "" {
		return "", errors.New("empty host")
	}
	if ip := net.ParseIP(h); ip != nil {
		if strings.Contains(h, "%") {
			return "", errors.New("zoned IPv6 addresses are not supported")
		}
		return ip.String(), nil
	}
	if len(h) > 253 {
		return "", errors.New("host name too long")
	}
	labels := strings.Split(h, ".")
	// A name whose last label is numeric ("127.1", "0x7f.1") is not a real
	// host name, but some resolvers turn it into an IP address. Reject it so it
	// cannot slip past an IP rule.
	if last := labels[len(labels)-1]; isNumericLabel(last) {
		return "", errors.New("malformed host: numeric top-level label")
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return "", errors.New("malformed host name")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("malformed host name")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if c > 0x7f {
				return "", errors.New("non-ASCII host name; use the punycode (xn--) form")
			}
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", errors.New("malformed host name")
			}
		}
	}
	return h, nil
}

func isNumericLabel(s string) bool {
	if strings.HasPrefix(s, "0x") {
		return true
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// LogPatterns returns every compiled pattern, whether or not redaction is
// enabled, so the audit log can scrub matching text from what it records.
func (p *Policy) LogPatterns() []CompiledPattern { return p.patterns }
