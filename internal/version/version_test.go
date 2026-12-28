package version

import "testing"

func TestDevelopmentDefaults(t *testing.T) {
	if Version != "0.1.0-dev" || Commit != "none" {
		t.Fatalf("unexpected development build: %s (%s)", Version, Commit)
	}
}
