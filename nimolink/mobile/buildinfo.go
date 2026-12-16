//go:build ignore

// Prints what "go version -m" prints, also for the go.o of an iOS static
// library: for an arm64 Mach-O object "go version -m" prints nothing, as
// debug/buildinfo looks for the section's bytes through the segment's file
// offset, and an object's sections are not laid out that way. build.sh reads
// the modules for THIRD_PARTY_NOTICES.txt with it:
//
//	go run ./mobile/buildinfo.go <Go binary or object>...
package main

import (
	"debug/buildinfo"
	"debug/macho"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"strings"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: go run buildinfo.go <Go binary or object>...")
		os.Exit(2)
	}
	for _, name := range os.Args[1:] {
		bi, err := read(name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
			os.Exit(1)
		}
		fmt.Printf("%s: %s\n", name, bi.GoVersion)
		for _, l := range strings.Split(strings.TrimSuffix(bi.String(), "\n"), "\n") {
			if !strings.HasPrefix(l, "go\t") {
				fmt.Printf("\t%s\n", l)
			}
		}
	}
}

func read(name string) (*debug.BuildInfo, error) {
	f, err := macho.Open(name)
	if err != nil { // ELF, a universal Mach-O file, the rest
		return buildinfo.ReadFile(name)
	}
	defer f.Close()
	s := f.Section("__go_buildinfo")
	if s == nil {
		return nil, errors.New("no __go_buildinfo section")
	}
	b, err := s.Data()
	if err != nil {
		return nil, err
	}
	return parse(b)
}

// parse reads the build information as Go 1.18 and later write it (see
// debug/buildinfo): a 32-byte header, "\xff Go buildinf:", the pointer size
// and flags (2: the strings follow inline), then the Go version and the
// module information, each a uvarint length and the bytes, the module
// information with 16 bytes of framing at each end.
func parse(b []byte) (*debug.BuildInfo, error) {
	if len(b) < 32 || string(b[:14]) != "\xff Go buildinf:" || b[15]&2 == 0 {
		return nil, errors.New("no Go build information with inline strings")
	}
	vers, rest, err := uvarintString(b[32:])
	if err != nil {
		return nil, err
	}
	mod, _, err := uvarintString(rest)
	if err != nil {
		return nil, err
	}
	if len(mod) < 33 || mod[len(mod)-17] != '\n' {
		return nil, errors.New("module information without its framing")
	}
	bi, err := debug.ParseBuildInfo(mod[16 : len(mod)-16])
	if err != nil {
		return nil, err
	}
	bi.GoVersion = vers
	return bi, nil
}

func uvarintString(b []byte) (string, []byte, error) {
	n, k := binary.Uvarint(b)
	if k <= 0 || n > uint64(len(b)-k) {
		return "", nil, errors.New("Go build information cut short")
	}
	return string(b[k : k+int(n)]), b[k+int(n):], nil
}
