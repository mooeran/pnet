package build

import "strings"

var (
	CurrentCommit  string
	CurrentBuild   string
	CurrentVersion string
)

const defaultVersion = "v0.1"

func AppVersion() string {
	ver := CurrentVersion
	if ver == "" {
		ver = defaultVersion
	}
	if CurrentBuild != "" {
		vers := strings.Split(CurrentVersion, ".")
		if len(vers) < 4 {
			ver += "." + CurrentBuild
		}
	}
	if CurrentCommit != "" {
		ver += "+" + CurrentCommit
	}
	if !strings.HasPrefix(ver, "v") {
		return "v" + ver
	}
	return ver
}
