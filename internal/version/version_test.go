package version

import "testing"

func TestString(t *testing.T) {
	oldVersion, oldCommit := Version, Commit
	t.Cleanup(func() { Version, Commit = oldVersion, oldCommit })

	Version, Commit = "1.2.3-rc.1", "abcd1234"
	if got, want := String(), "fairtail 1.2.3-rc.1 (abcd1234)"; got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}
}
