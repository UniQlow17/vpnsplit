package desktop

import _ "embed"

//go:embed logo.png
var logoPNG []byte

//go:embed logo.icns
var logoICNS []byte

//go:embed launcher.sh
var launcherSH []byte

//go:embed Info.plist
var infoPlist []byte

const managedMark = "vpnsplit-managed"
