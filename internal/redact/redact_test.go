package redact

import (
	"strings"
	"testing"
)

func TestSecretsRedaction(t *testing.T) {
	r := New(true, false)
	cases := []struct {
		name, in, want string
	}{
		{"password kv", "login password=hunter2 user=bob", "login password=[REDACTED] user=bob"},
		{"api key colon", "config api_key: ABCDEF123456", "config api_key: [REDACTED]"},
		{"quoted token", `body {"token": "abc def ghi"}`, `body {"token": [REDACTED]}`},
		{"bearer", "Authorization: Bearer abcdef1234567890XYZ", "Authorization: Bearer [REDACTED]"},
		{"url userinfo", "connect https://alice:s3cr3t@example.com/path ok", "connect https://[REDACTED]@example.com/path ok"},
		{"aws key", "key AKIAIOSFODNN7EXAMPLE used", "key [REDACTED_AWS_KEY] used"},
		{"jwt", "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5NXgL0n3I9PlFUP0THsR8U end", "jwt [REDACTED_JWT] end"},
		{"private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----", "[REDACTED_PRIVATE_KEY]"},
		{"github token", "token ghp_abcdefghijklmnopqrstuvwxyz0123456789", "token [REDACTED_TOKEN]"},
		{"plain text untouched", "The service failed to start with error 1053", "The service failed to start with error 1053"},
		{"no token false positive", "tokenizer enabled, passwordless login", "tokenizer enabled, passwordless login"},
	}
	for _, tc := range cases {
		if got := r.Text(tc.in); got != tc.want {
			t.Errorf("%s: Text(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}
	if r.Total() == 0 {
		t.Fatal("expected non-zero replacement count")
	}
	counts := r.Counts()
	if counts["key_value_secret"] != 3 {
		t.Fatalf("expected 3 key_value_secret replacements, got %v", counts)
	}
	for _, rule := range []string{"auth_scheme", "url_userinfo", "aws_access_key", "jwt", "private_key_block", "github_token"} {
		if counts[rule] != 1 {
			t.Errorf("expected 1 %s replacement, got %v", rule, counts)
		}
	}
}

func TestPIIRedaction(t *testing.T) {
	piiOff := New(true, false)
	in := "user alice@example.com from 192.168.1.20 mac 00:1A:2B:3C:4D:5E"
	if got := piiOff.Text(in); got != in {
		t.Fatalf("PII changed while disabled: %q", got)
	}
	piiOn := New(false, true)
	got := piiOn.Text(in)
	for _, leak := range []string{"alice@example.com", "192.168.1.20", "00:1A:2B:3C:4D:5E"} {
		if strings.Contains(got, leak) {
			t.Errorf("PII leak %q in %q", leak, got)
		}
	}
	for _, want := range []string{"[EMAIL]", "[IP]", "[MAC]"} {
		if !strings.Contains(got, want) {
			t.Errorf("expected %s in %q", want, got)
		}
	}
}

func TestDisabledAndNil(t *testing.T) {
	if New(false, false).Enabled() {
		t.Fatal("expected disabled redactor")
	}
	var nilR *Redactor
	if nilR.Enabled() {
		t.Fatal("nil redactor should be disabled")
	}
	if got := nilR.Text("password=hunter2"); got != "password=hunter2" {
		t.Fatalf("nil redactor changed text: %q", got)
	}
	off := New(false, false)
	if got := off.Text("password=hunter2"); got != "password=hunter2" {
		t.Fatalf("disabled redactor changed text: %q", got)
	}
}
