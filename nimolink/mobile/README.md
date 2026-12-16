# The mobile library

`nimolink/mobile` (Go package `nimolink`) is NimoLink for the iOS and Android
apps: the same engine as the `nimolink` command line, bound with gomobile.
Its interface is in `api.go`; the configuration and network JSON it takes are
in `config.go` and `network.go`, and the protocol it speaks to the NAS is in
`../PROTOCOL.md`. `API.md` is what gomobile makes of it for Swift and Kotlin.

## Building

```sh
bash nimolink/mobile/build.sh ios     [version]   # macOS with Xcode
bash nimolink/mobile/build.sh android [version]   # Linux or macOS
```

`version` defaults to `0.0.0-dev`; the library's `Version()` returns
`<version>+<commit>` (`.dirty` after the commit when `nimolink/` has changes
not committed). The outputs go to `nimolink/build/`:

| | |
|---|---|
| `Nimolink.xcframework`, `Nimolink.xcframework.zip` | iOS 15 and later: `ios-arm64` (iPhone) and `ios-arm64_x86_64-simulator`; the zip also holds `THIRD_PARTY_NOTICES.txt` |
| `nimolink.aar`, `nimolink-sources.jar` | Android: `arm64-v8a`, `armeabi-v7a`, `x86_64`; `minSdk` 25; Java package `com.nimopc.nimolink`; the aar also holds `THIRD_PARTY_NOTICES.txt` |
| `THIRD_PARTY_NOTICES.txt` | the third-party software in the library and the license texts that come with it |
| `SHA256SUMS` | the checksums of the zip, or of the aar and its sources, and of the notices |

Both strip symbols (`-s -w`) and source paths (`-trimpath`; the module
information still names the directory the library was built in, because
gomobile points the module at it).

- **iOS: no bitcode.** gomobile compiles the C parts with `-fembed-bitcode`,
  which Xcode 14 deprecated and the App Store no longer accepts. The script
  has clang drop that flag (`CCC_OVERRIDE_OPTIONS`) and rebuilds every package
  (`-a`, as Go's build cache does not know that variable). It then lists every
  object of every architecture of both slices with `otool -l` and fails if any
  has an `__LLVM` section other than `__asm`: bitcode is `__LLVM,__bitcode`
  (with `__LLVM,__cmdline`). Go's linker always writes a one-byte
  `__LLVM,__asm` into `go.o`, a marker that says the Go code has no bitcode.
- **Android: 16 KB pages.** The build checks that the 64-bit `libgojni.so`
  (`arm64-v8a`, `x86_64`) have their `LOAD` segments aligned to 16 KB
  (`llvm-readelf -lW`), as Google Play requires of apps with `targetSdk` 35
  and up on 64-bit devices, and fails otherwise. Android has no 16 KB pages
  on 32-bit, so `armeabi-v7a` keeps 4 KB.
- **Android: R8 rules.** The aar's `proguard.txt` (the rules R8 applies to the
  app that uses it) keeps `go.**` and `com.nimopc.nimolink.**` with all their
  members, which JNI looks up by name. gomobile writes
  `-keep class com.nimopc.** { *; }`, which would also keep the app's own
  classes if they live under `com.nimopc`; the script narrows it, after
  checking that the aar has no class outside those two packages.
- **Third-party notices.** `THIRD_PARTY_NOTICES.txt` lists what the binaries
  were linked from, as their Go build information records it (`buildinfo.go`,
  like `go version -m`): the Go runtime and standard library and every module,
  with its version, where to get its source, and its license files in full
  from the module cache. The build fails if a module has none.

The script installs nothing but the Go toolchain. It needs:

- Go: any version from 1.21 on; the script builds with exactly the toolchain
  `nimolink/go.mod` names (`GOTOOLCHAIN`), which the go command fetches.
- gomobile and gobind at the version in `go.mod`:
  `go install golang.org/x/mobile/cmd/gomobile@<version> golang.org/x/mobile/cmd/gobind@<version>`
  (`<version>` is the `golang.org/x/mobile` line of `nimolink/go.mod`), with
  `$(go env GOPATH)/bin` on `PATH`.
- iOS: macOS with Xcode (`xcodebuild`, `otool`, `lipo`, `ar`, `ditto`).
- Android: JDK 17 (`javac` on `PATH`), the Android SDK with one
  `platforms;android-<n>` (`ANDROID_HOME`), and NDK r28 or later
  (`ANDROID_NDK_HOME`, else the newest under `$ANDROID_HOME/ndk`), all
  installable with `sdkmanager`; `unzip` and `zip`.

## Checks that need no phone

```sh
cd nimolink
GOWORK=off go test -p 2 ./mobile/                       # the library against an in-process fake NAS
CGO_ENABLED=1 GOOS=ios GOARCH=arm64 GOWORK=off go vet ./mobile/...
CGO_ENABLED=0 GOOS=android GOARCH=arm64 GOWORK=off go vet ./mobile/...
GOWORK=off go test -p 2 -tags soak -run TestSoak -timeout 40m ./mobile/   # half an hour, looking for leaks
```

`e2e/netns.sh` with `CLIENT=mobile` runs the end-to-end checks against a real
NAS through this library (see the top of that script).
