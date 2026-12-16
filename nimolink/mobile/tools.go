//go:build tools

package nimolink

// gomobile bind needs golang.org/x/mobile/bind in this module's build list.
import _ "golang.org/x/mobile/bind"
