package osprofile

import (
	"strings"
	"testing"
)

func TestDetect(t *testing.T) {
	for _, tc := range []struct{ release, id, version string }{
		{"ID=debian\nVERSION_ID=\"12\"\n", "debian", "12"},
		{"ID='debian'\nVERSION_ID=13", "debian", "13"},
		{"ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"", "ubuntu", "24.04"},
		{"ID=ubuntu\nVERSION_ID=22.04", "", ""},
		{"ID=other\nID_LIKE=debian\nVERSION_ID=12", "", ""},
		{"ID=debian\nVERSION_ID=14", "", ""},
		{"ID=debian", "", ""},
		{"", "", ""},
	} {
		p, err := Detect(func(argv ...string) (string, error) {
			if strings.Join(argv, " ") != "cat /etc/os-release" {
				t.Fatal(argv)
			}
			return tc.release, nil
		})
		if (err != nil) != (tc.id == "") || p.ID != tc.id || p.Version != tc.version {
			t.Errorf("%q: %+v %v", tc.release, p, err)
		}
	}
}

func TestAPT(t *testing.T) {
	const refresh = `APT::Periodic::Update-Package-Lists "1";`
	const upgrades = `APT::Periodic::Unattended-Upgrade "1";`
	const daily = refresh + "\n" + upgrades
	for _, tc := range []struct {
		config string
		ok     bool
	}{
		{daily, true},
		{strings.ReplaceAll(daily, "1", "7"), true},
		{strings.Replace(daily, "1", "0", 1), false},
		{strings.Replace(daily, "1", "bad", 1), false},
		{upgrades, false},
		{refresh + "\n" + `APT::Periodic::Unattended-Upgrade "0";`, false},
		{"\n" + strings.ToLower(daily) + "\n", true},
		{"", false},
		{`APT::Periodic::Update-Package-Lists "1";`, false},
		{`APT::Periodic::Unattended-Upgrade "0";`, false},
		{`APT::Periodic::Unattended-Upgrade "10";`, false},
		{`APT::Periodic::Enable "0";` + "\n" + daily, false},
	} {
		_, err := checkAPT(func(argv ...string) (string, error) {
			if argv[0] == "dpkg-query" {
				return "install ok installed", nil
			}
			if argv[0] == "apt-config" {
				return tc.config, nil
			}
			if argv[1] == "is-enabled" {
				return "enabled", nil
			}
			return "active", nil
		})
		if (err == nil) != tc.ok {
			t.Errorf("%q: %v", tc.config, err)
		}
	}
}
