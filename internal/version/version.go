// Package version holds build information set by the release linker.
package version

var (
	Version = "0.2.1"
	Commit  = "none"
)

// String returns the build identification printed by --version.
func String() string {
	return "fairtail " + Version + " (" + Commit + ")"
}
