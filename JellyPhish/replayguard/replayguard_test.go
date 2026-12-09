package replayguard

import "testing"

func TestDisabledByDefault(t *testing.T) {
	if (&Guard{}).Enabled() {
		t.Fatal("zero-value guard should be disabled")
	}
}

func TestConfigureTogglesState(t *testing.T) {
	Configure(true)
	defer Configure(false)
	if !Default.Enabled() {
		t.Fatal("guard should be enabled after Configure(true)")
	}
	Configure(false)
	if Default.Enabled() {
		t.Fatal("guard should be disabled after Configure(false)")
	}
}
