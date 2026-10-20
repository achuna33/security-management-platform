package supplement

import (
	"testing"

	"com.codeaudit/go-audit-server/internal/config"
)

func TestPolicyDefaultDisabled(t *testing.T) {
	policy := NewPolicy(config.New(nil, nil, nil))
	if policy.GloballyEnabled() {
		t.Fatal("default global flag must be off")
	}
	if policy.IsEnabled(12) {
		t.Fatal("default must disable all projects")
	}
}

func TestPolicyGlobalEnable(t *testing.T) {
	policy := NewPolicy(config.New(map[string]string{
		config.KeySupplementInProcess: "true",
	}, nil, nil))
	if !policy.GloballyEnabled() || !policy.IsEnabled(99) {
		t.Fatal("global switch must enable every project")
	}
}

func TestPolicyAllowlistGrayscale(t *testing.T) {
	policy := NewPolicy(config.New(map[string]string{
		config.KeySupplementInProcessProjectID: "12, 34, x, ",
	}, nil, nil))
	if !policy.HasProjectAllowlist() {
		t.Fatal("expected non-empty allowlist")
	}
	if !policy.IsEnabled(12) || !policy.IsEnabled(34) {
		t.Fatal("allowlisted projects must be enabled")
	}
	if policy.IsEnabled(56) {
		t.Fatal("non-allowlisted project must stay disabled")
	}
}

func TestPolicyUnknownProjectOnlyGlobal(t *testing.T) {
	policy := NewPolicy(config.New(nil, nil, nil))
	if policy.IsEnabled(0) {
		t.Fatal("unknown project must be rejected when global off")
	}
}
