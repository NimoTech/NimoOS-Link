#!/usr/bin/env bash
# Build the mobile library for the apps (see README.md next to this file).
#
#   bash nimolink/mobile/build.sh ios|android [version]
#
# ios      build/Nimolink.xcframework(.zip): iPhone, and the simulator on Apple
#          silicon and Intel Macs. Needs macOS with Xcode. Built without
#          bitcode; the build fails if any slice still carries some.
# android  build/nimolink.aar: arm64-v8a, armeabi-v7a and x86_64, minSdk 25,
#          Java package com.nimopc.nimolink. Needs JDK 17, the Android SDK
#          (ANDROID_HOME), NDK r28 or later (ANDROID_NDK_HOME, else the newest
#          under $ANDROID_HOME/ndk) and zip. The 64-bit libgojni.so must have
#          their LOAD segments aligned for 16 KB pages, or the build fails. The
#          aar's R8/ProGuard rules keep only this library's classes.
#
# version defaults to 0.0.0-dev; the library reports it as <version>+<commit>.
# Both also write build/THIRD_PARTY_NOTICES.txt (the Go modules linked in, read
# from the binaries, with their license texts; also inside the zip and the
# aar) and build/SHA256SUMS, and print the sizes. Nothing is installed (except
# the Go toolchain go.mod names, which the go command fetches): a missing tool
# is named, with how to get it.
set -euo pipefail

fail() { echo "error: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "$1 not found: $2"; }

target=${1:-}
version=${2:-0.0.0-dev}
case "$target" in
  ios | android) ;;
  *) echo "usage: build.sh ios|android [version]" >&2; exit 2 ;;
esac
[[ $version =~ ^[0-9A-Za-z.+-]+$ ]] || fail "version $version: use letters, digits, '.', '-' and '+' only"

module=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd) # nimolink/
cd "$module"
mobile_version=$(awk '$1 == "golang.org/x/mobile" {print $2}' go.mod)
[ -n "$mobile_version" ] || fail "go.mod does not require golang.org/x/mobile"
need go "install Go (go.mod's toolchain line fetches the right version)"
export GOWORK=off
# Build with exactly the toolchain go.mod names (the go command fetches it if
# need be). gomobile runs go in directories of its own, outside this module,
# so that toolchain also goes first on PATH.
want=$(awk '$1 == "toolchain" {print $2}' go.mod)
[ -n "$want" ] || fail "go.mod has no toolchain line"
export GOTOOLCHAIN=$want
goroot=$(go env GOROOT) || fail "cannot get $want"
export PATH="$goroot/bin:$PATH"
have=$(go env GOVERSION)
[ "$have" = "$want" ] || fail "go is $have, go.mod wants $want"
need gomobile "go install golang.org/x/mobile/cmd/gomobile@$mobile_version"
need gobind "go install golang.org/x/mobile/cmd/gobind@$mobile_version"

commit=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
if [ "$commit" != unknown ] && [ -n "$(git status --porcelain -- . 2>/dev/null)" ]; then
  commit="$commit.dirty"
fi
ldflags="-s -w -X github.com/NimoTech/NimoOS-Link/nimolink/mobile.version=$version+$commit"
mkdir -p build
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}
size() { wc -c <"$1" | tr -d ' '; }

# notices <Go binary>...: writes build/THIRD_PARTY_NOTICES.txt from what the
# binaries' Go build information (as go version -m shows it; buildinfo.go
# also reads it from an arm64 go.o) says they were linked from:
# the Go runtime and standard library, and every module but this one, each
# with the license files at its root (LICENSE, COPYING, NOTICE, PATENTS) in
# full, from the module cache.
notices() {
  local info gov mods deps kind path ver dir files f copyright
  info=$(go run ./mobile/buildinfo.go "$@") || fail "cannot read the Go build information of $*"
  gov=$(awk '/^[^[:space:]]/ {print $NF}' <<<"$info" | LC_ALL=C sort -u)
  [ "$gov" = "$want" ] || fail "the binaries were built with $gov, not $want"
  # "dep <path> <version>" per module, or "local <path> <directory>" for one
  # replaced by a directory (a replacement by another module counts as that).
  # Sorted bytewise, so that macOS and Linux write the same file.
  mods=$(awk '
    function flush() { if (m != "") print m; m = "" }
    $1 == "dep" { flush(); m = "dep " $2 " " $3; next }
    $1 == "=>" && m != "" { split(m, d, " "); m = ($2 ~ /^[.\/]/) ? "local " d[2] " " $2 : "dep " $2 " " $3; next }
    { flush() }
    END { flush() }' <<<"$info" | LC_ALL=C sort -u)
  [ -n "$mods" ] || fail "no modules in the Go build information of $*"
  # "<path> <version> <directory in the module cache>" per module.
  deps=""
  while read -r kind path ver; do
    if [ "$kind" = local ]; then
      [ "$path" = github.com/NimoTech/NimoOS-Link/nimolink ] && continue
      fail "$path is replaced by the directory $ver: its license is not in the module cache"
    fi
    dir=$(go mod download -json "$path@$ver" | sed -n 's/^[[:space:]]*"Dir": "\(.*\)",*$/\1/p')
    [ -d "$dir" ] || fail "cannot download $path@$ver"
    deps="$deps$path $ver $dir"$'\n'
  done <<<"$mods"
  {
    echo "NimoLink mobile library $version+$commit: third-party software"
    echo
    echo "The library is built from github.com/NimoTech/NimoOS-Link/nimolink, under the"
    echo "Apache License 2.0 (the license of github.com/NimoTech/NimoOS-Link, below). It"
    echo "contains the following, as the Go build information of its binaries records"
    echo "it. The license texts that come with each follow in this order; the source of"
    echo "each is at the address given."
    echo
    printf '  %-34s %-36s %s\n' "Go runtime and standard library" "$want" "https://go.dev/dl/$want.src.tar.gz"
    while read -r path ver dir; do
      [ -n "$path" ] || continue
      dir=${dir#"$(go env GOMODCACHE)/"}
      printf '  %-34s %-36s %s\n' "$path" "$ver" "https://proxy.golang.org/${dir%@*}/@v/$ver.zip"
    done <<<"$deps"
    echo
    echo "================================================================================"
    echo "Go runtime and standard library, $want"
    echo
    echo "The standard library includes these modules, vendored into it:"
    grep '^# ' "$goroot/src/vendor/modules.txt" | while read -r _ path ver; do
      files=""
      for f in LICENSE PATENTS; do
        cmp -s "$goroot/$f" "$goroot/src/vendor/$path/$f" || files="$files $f"
      done
      if [ -z "$files" ]; then
        echo "  $path $ver, under the same LICENSE and PATENTS as Go (below)"
      else
        echo "  $path $ver, with its own$files:"
        for f in $files; do
          echo "---- $path/$f ----"
          cat "$goroot/src/vendor/$path/$f"
        done
      fi
    done
    for f in LICENSE PATENTS; do
      echo
      echo "---- $f ----"
      cat "$goroot/$f"
    done
    while read -r path ver dir; do
      [ -n "$path" ] || continue
      files=$(find "$dir" -maxdepth 1 -type f \( -iname 'licen[cs]e*' -o -iname 'copying*' -o -iname 'notice*' -o -iname 'patents*' \) | LC_ALL=C sort)
      [ -n "$files" ] || fail "$path@$ver has no license file at its root"
      echo
      echo "================================================================================"
      echo "$path $ver"
      while read -r f; do
        echo
        echo "---- ${f##*/} ----"
        cat "$f"
      done <<<"$files"
      # A license that refers to "the above copyright notice" without one
      # (wireguard-go's MIT): the notices its Go files carry instead.
      if ! while read -r f; do cat "$f"; done <<<"$files" | grep -E '^[[:space:]]*Copyright (\([Cc]\)|©|[0-9])' >/dev/null; then
        copyright=$(grep -rhI --include='*.go' -m1 -E 'Copyright (\([Cc]\)|©|[0-9])' "$dir" | sed 's/^[[:space:]*\/]*//' | LC_ALL=C sort -u) || true
        if [ -n "$copyright" ]; then
          echo
          echo "---- copyright notices in its source files ----"
          echo "$copyright"
        fi
      fi
    done <<<"$deps"
  } >build/THIRD_PARTY_NOTICES.txt
}

case "$target" in
ios)
  [ "$(uname -s)" = Darwin ] || fail "the iOS library is built on macOS with Xcode"
  need xcodebuild "install Xcode and run xcode-select"
  for t in otool lipo ar ditto; do need "$t" "install Xcode and run xcode-select"; done
  rm -rf build/Nimolink.xcframework build/Nimolink.xcframework.zip build/THIRD_PARTY_NOTICES.txt
  # No bitcode: Xcode 14 deprecated it and the App Store rejects apps that
  # carry it, but gomobile still compiles every C file with -fembed-bitcode
  # (cmd/gomobile/env.go). CCC_OVERRIDE_OPTIONS has clang drop that argument
  # ('#': without a note about it on stderr). -a rebuilds every package: Go's
  # build cache does not know this variable and would hand back objects an
  # earlier build compiled with bitcode. The check below is what counts.
  CCC_OVERRIDE_OPTIONS='#x-fembed-bitcode' gomobile bind -a \
    -target=ios/arm64,iossimulator/arm64,iossimulator/amd64 -iosversion=15.0 \
    -trimpath -ldflags="$ldflags" -o build/Nimolink.xcframework ./mobile
  device=build/Nimolink.xcframework/ios-arm64/Nimolink.framework/Nimolink
  [ -f "$device" ] || fail "the xcframework has no ios-arm64 slice"
  # Every slice, every architecture, every object: no __LLVM section but the
  # __LLVM,__asm marker (bitcode is __LLVM,__bitcode with __LLVM,__cmdline in an
  # object, an __LLVM segment in a linked file). Go's linker always writes
  # that one-byte marker into go.o: it tells Apple's tools the code there has
  # no bitcode (cmd/link/internal/ld/macho.go).
  bins=(build/Nimolink.xcframework/*/Nimolink.framework/Nimolink)
  [ "${#bins[@]}" -eq 2 ] || fail "expected 2 slices in the xcframework, found ${#bins[@]}"
  gos=()
  for bin in "${bins[@]}"; do
    slice=$(basename "$(dirname "$(dirname "$bin")")")
    archs=$(lipo -archs "$bin")
    otool -arch all -l "$bin" >"$tmp/$slice.otool"
    llvm=$(awk '
      /^[^[:space:]].*:$/ { member = $0 }
      $1 == "Load" { sect = "" }
      $1 == "sectname" { sect = $2 }
      $1 == "segname" && $2 == "__LLVM" { print member " __LLVM," (sect == "" ? "(segment)" : sect) }
    ' "$tmp/$slice.otool")
    objects=$(grep -c '^Load command 0$' "$tmp/$slice.otool" || true)
    nasm=$(grep -c ' __LLVM,__asm$' <<<"$llvm" || true)
    bad=$(grep -v ' __LLVM,__asm$' <<<"$llvm" || true)
    [ -z "$bad" ] || fail "$slice carries bitcode:"$'\n'"$bad"
    echo "$slice ($archs): $objects objects, no bitcode (__LLVM,__asm markers: $nasm)"
    for arch in $archs; do
      lipo "$bin" -thin "$arch" -output "$tmp/$slice-$arch.a"
      (cd "$tmp" && ar -p "$slice-$arch.a" go.o >"$slice-$arch.go.o") || fail "$slice $arch has no go.o"
      gos+=("$tmp/$slice-$arch.go.o")
    done
  done
  notices "${gos[@]}"
  # The zip holds the xcframework and the notices side by side. ditto, as
  # Xcode zips a framework (symbolic links and permissions kept).
  mkdir "$tmp/zip"
  ditto build/Nimolink.xcframework "$tmp/zip/Nimolink.xcframework"
  cp build/THIRD_PARTY_NOTICES.txt "$tmp/zip/"
  ditto -c -k --sequesterRsrc "$tmp/zip" build/Nimolink.xcframework.zip
  outputs=(Nimolink.xcframework.zip THIRD_PARTY_NOTICES.txt)
  sizes="Nimolink.xcframework.zip $(size build/Nimolink.xcframework.zip) bytes; ios-arm64 slice $(size "$device") bytes"
  ;;
android)
  sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
  [ -n "$sdk" ] && [ -d "$sdk/platforms" ] || fail "set ANDROID_HOME to the Android SDK (with a platforms;android-<n> installed)"
  ndk=${ANDROID_NDK_HOME:-}
  if [ -z "$ndk" ] && [ -d "$sdk/ndk" ]; then
    newest=$(for d in "$sdk"/ndk/*/; do basename "$d"; done | sort -t. -k1,1n -k2,2n -k3,3n | tail -1)
    [ "$newest" = "*" ] || ndk=$sdk/ndk/$newest
  fi
  [ -n "$ndk" ] && [ -f "$ndk/source.properties" ] || fail "no NDK: set ANDROID_NDK_HOME, or install ndk;<r28 or later> with sdkmanager"
  ndk_major=$(sed -n 's/^Pkg.Revision *= *\([0-9]*\).*/\1/p' "$ndk/source.properties")
  [ "${ndk_major:-0}" -ge 28 ] || fail "NDK $ndk is r$ndk_major: use r28 or later (16 KB pages by default)"
  need javac "install JDK 17 and put it on PATH (or set JAVA_HOME and PATH)"
  readelf=$(find "$ndk/toolchains/llvm/prebuilt" -path '*/bin/llvm-readelf' | head -1)
  [ -n "$readelf" ] || fail "no llvm-readelf in $ndk"
  need unzip "install unzip"
  need zip "install zip"
  export ANDROID_HOME=$sdk ANDROID_NDK_HOME=$ndk
  rm -f build/nimolink.aar build/nimolink-sources.jar build/THIRD_PARTY_NOTICES.txt
  gomobile bind -target=android/arm64,android/arm,android/amd64 -androidapi 25 -javapkg com.nimopc \
    -trimpath -ldflags="$ldflags" -o build/nimolink.aar ./mobile
  # Google Play: apps targeting Android 15 (targetSdk 35) and up must run on
  # 64-bit devices with 16 KB pages, so arm64-v8a and x86_64 must be aligned to
  # 16 KB. Android has no 16 KB pages on 32-bit; armeabi-v7a keeps 4 KB.
  unzip -q build/nimolink.aar 'jni/*' -d "$tmp"
  so_sizes=""
  sos=()
  for abi in arm64-v8a armeabi-v7a x86_64; do
    so=$tmp/jni/$abi/libgojni.so
    [ -f "$so" ] || fail "the aar has no $abi/libgojni.so"
    align=$("$readelf" -lW "$so" | awk '$1 == "LOAD" {print $NF}' | sort -u | paste -sd, -)
    case "$abi" in
      arm64-v8a | x86_64)
        [ "$align" = 0x4000 ] || fail "$abi/libgojni.so: LOAD segments aligned to $align, not 0x4000 (16 KB pages)"
        ;;
    esac
    so_sizes="$so_sizes $abi $(size "$so") (LOAD align $align)"
    sos+=("$so")
  done
  notices "${sos[@]}"
  # The rules R8 applies to the app (proguard.txt, the consumer rules): JNI
  # finds the classes and their members by name, so they must keep them all.
  # gomobile keeps go.* and everything under -javapkg (com.nimopc.**), which
  # would also keep the app's own classes from R8 if the app lives under
  # com.nimopc; keep go.* and com.nimopc.nimolink.* only, after checking that
  # the aar has no class elsewhere.
  printf '%s\n' '-keep class go.** { *; }' '-keep class com.nimopc.** { *; }' >"$tmp/proguard.gomobile"
  unzip -p build/nimolink.aar proguard.txt | cmp -s - "$tmp/proguard.gomobile" ||
    fail "gomobile's proguard.txt is not what this script replaces: check it and update the script"
  unzip -p build/nimolink.aar classes.jar >"$tmp/classes.jar"
  others=$(unzip -Z1 "$tmp/classes.jar" | grep '\.class$' | grep -v -e '^go/' -e '^com/nimopc/nimolink/' || true)
  [ -z "$others" ] || fail "classes.jar has classes the rules would not keep:"$'\n'"$others"
  mkdir "$tmp/aar"
  printf '%s\n' '-keep class go.** { *; }' '-keep class com.nimopc.nimolink.** { *; }' >"$tmp/aar/proguard.txt"
  cp build/THIRD_PARTY_NOTICES.txt "$tmp/aar/"
  # Dated 1980-01-01 like gomobile's own entries.
  (cd "$tmp/aar" && TZ=UTC touch -t 198001010000 proguard.txt THIRD_PARTY_NOTICES.txt &&
    TZ=UTC zip -q -X "$module/build/nimolink.aar" proguard.txt THIRD_PARTY_NOTICES.txt)
  sizes="nimolink.aar $(size build/nimolink.aar) bytes, libgojni.so:$so_sizes"
  outputs=(nimolink.aar)
  [ ! -f build/nimolink-sources.jar ] || outputs+=(nimolink-sources.jar)
  outputs+=(THIRD_PARTY_NOTICES.txt)
  ;;
esac

(cd build && sha256 "${outputs[@]}" >SHA256SUMS)
echo "built nimolink-mobile $version+$commit for $target: $sizes"
echo "checksums in build/SHA256SUMS"
