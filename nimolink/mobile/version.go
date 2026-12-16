package nimolink

// version is set when building:
// -ldflags "-X github.com/NimoTech/NimoOS-Link/nimolink/mobile.version=0.1.0+0656d7e".
var version = "dev"

// Version is the library's version, e.g. "0.1.0+0656d7e".
func Version() string { return version }
