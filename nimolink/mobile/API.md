# The generated interface

What gomobile makes of `api.go`, archived so that a change to the names the
apps see shows up in review. Names are only ever added (design §3.9): when the
exported names change, regenerate both blocks below in the same change.

Made with `golang.org/x/mobile` `v0.0.0-20261210021432-8278c22f72ca` and
Go 1.26.12:

- **Objective-C** (Swift imports it): `Nimolink.objc.h`, which `gomobile bind
  -target=ios` copies unchanged into each `Nimolink.framework/Headers/` of the
  xcframework. Here it was generated on Linux the way gomobile does it, from
  `nimolink/`:
  `GOWORK=off GOOS=ios CGO_ENABLED=1 gobind -lang=go,objc -tags=ios -outdir=<dir> ./mobile`,
  then `<dir>/src/gobind/Nimolink.objc.h` without its doc comments (they are
  `api.go`'s), blank lines and gobind's own `#include`s.
- **Java** (Kotlin uses it): `javap -cp classes.jar com.nimopc.nimolink.{Nimolink,Tunnel,Host,Settings,Status,Event,KeyPair}`,
  with `classes.jar` from `build/nimolink.aar` (`build.sh android`).

## Against design §3.7

§3.7 sketched the generated code before the first build; the differences:

1. **`networkChanged` can fail** (bad network JSON, as §3.2 says): Swift
   `try tunnel.networkChanged(json)`, Kotlin `throws Exception`. §3.7's Swift
   calls it without `try`.
2. **Two ways to make a `Tunnel`**: the initializer (Swift
   `NimolinkTunnel(host)`, which may return nil like any gomobile
   initializer, hence §3.7's `!`; Kotlin `Tunnel(host)`) and the function
   `NimolinkNewTunnel(host)` / `Nimolink.newTunnel(host)`. They are the same.
3. **Swift names the protocol `NimolinkHostProtocol`**: the header declares both
   a protocol and a class `NimolinkHost` (the class wraps a Go value), and
   Swift renames the protocol, as §3.7 has it. Implement the protocol.
4. **Integer types**: Go `int` is `long` in Objective-C (Swift `Int`) and
   `long` in Java (Kotlin `Long`); Go `int64` is `int64_t` (Swift `Int64`) and
   `long`. So `protect(fd)`, `log(level, line)`, `Settings.prefixLength` and
   `Settings.mtu` are `Int`/`Long`; the `…Ms` and byte counters are
   `Int64`/`Long`. As in §3.7.
5. **Constants** are globals: Swift `NimolinkStateReady`, `NimolinkKindStopped`…;
   Kotlin `Nimolink.StateReady`, `Nimolink.KindStopped`…. Besides the values
   of §3.5 and §3.6 there are `CodeBadAddress` (a `warning`: an entry of the
   network JSON was skipped), the `Network…` kinds of §3.4, the `PathMode…`
   values of §3.3's `options.path_mode`, the `Relay…` values of
   `Status.relay`, and the `Log…` levels.
6. **The constants' comments in the header are misleading.** `api.go` documents
   the codes in groups ("repair_required" above `CodeClientInvalid`,
   `CodeTokenInvalid`, …); gobind sorts the constants and keeps a group's
   comment only on its first one. Which code goes with which `kind` is the
   table in §3.6, or `api.go`.

Everything else (classes, fields, methods, their order of parameters, and which
throw) is as §3.2 and §3.7 have it.

## Sizes

From the first run of the build workflow, at `443bf56` (stripped,
`-trimpath`). They move a little with every change.

Android:

| | bytes | gzip -9 |
|---|---:|---:|
| `nimolink.aar` | 9,444,354 | |
| `libgojni.so` arm64-v8a | 7,627,056 | 2,901,628 |
| `libgojni.so` armeabi-v7a | 7,535,232 | 3,072,606 |
| `libgojni.so` x86_64 | 8,280,496 | 3,160,875 |

A phone installs the one for its ABI. How much the APK or the download grows
depends on how the app packages native libraries (stored or compressed), so it
is measured in the app.

iOS:

| | bytes | gzip -9 |
|---|---:|---:|
| `Nimolink.xcframework.zip` | 9,882,235 | |
| `Nimolink` in `ios-arm64` (arm64) | 9,240,528 | 3,264,286 |
| `Nimolink` in `ios-arm64_x86_64-simulator` | 18,143,736 | 6,567,183 |

`Nimolink` is a static library (gomobile builds it with
`-buildmode=c-archive`): the app links it and does not embed it, and the
linker keeps only what is used. How much the app grows (design §12 question 8:
under about 10 MB for the main app) is measured in the app, with Xcode on a
Mac.

The frameworks' `Info.plist` says `MinimumOSVersion` `100.0`: gomobile writes
that into every framework it makes, as a workaround for a Swift Package
Manager issue. The code itself is built for iOS 15.0 (`-iosversion=15.0`;
every object's `LC_BUILD_VERSION` says `minos 15.0`).

## Objective-C

```objc
@class NimolinkEvent;
@class NimolinkKeyPair;
@class NimolinkSettings;
@class NimolinkStatus;
@class NimolinkTunnel;
@protocol NimolinkHost;
@class NimolinkHost;
@protocol NimolinkHost <NSObject>
- (void)log:(long)level line:(NSString* _Nullable)line;
- (void)onEvent:(NimolinkEvent* _Nullable)e;
- (void)onStatus:(NimolinkStatus* _Nullable)s;
- (BOOL)protect:(long)fd;
- (NSString* _Nonnull)resolve:(NSString* _Nullable)host;
@end
@interface NimolinkEvent : NSObject <goSeqRefInterface> {
}
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nonnull instancetype)init;
@property (nonatomic) NSString* _Nonnull kind;
@property (nonatomic) NSString* _Nonnull code;
@property (nonatomic) NSString* _Nonnull message;
@property (nonatomic) BOOL fatal;
@property (nonatomic) int64_t atMs;
@property (nonatomic) NSString* _Nonnull path;
@property (nonatomic) NSString* _Nonnull endpoint;
@property (nonatomic) int64_t elapsedMs;
@end
@interface NimolinkKeyPair : NSObject <goSeqRefInterface> {
}
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nonnull instancetype)init;
@property (nonatomic) NSString* _Nonnull privateKey;
@property (nonatomic) NSString* _Nonnull publicKey;
@end
@interface NimolinkSettings : NSObject <goSeqRefInterface> {
}
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nonnull instancetype)init;
@property (nonatomic) NSString* _Nonnull address;
@property (nonatomic) long prefixLength;
@property (nonatomic) NSString* _Nonnull subnetMask;
@property (nonatomic) NSString* _Nonnull route;
@property (nonatomic) long mtu;
@property (nonatomic) NSString* _Nonnull nasAddress;
@end
@interface NimolinkStatus : NSObject <goSeqRefInterface> {
}
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nonnull instancetype)init;
@property (nonatomic) NSString* _Nonnull state;
@property (nonatomic) int64_t stateSinceMs;
@property (nonatomic) NSString* _Nonnull path;
@property (nonatomic) NSString* _Nonnull endpoint;
@property (nonatomic) int64_t lastHandshakeMs;
@property (nonatomic) int64_t firstHandshakeAfterMs;
@property (nonatomic) int64_t rxBytes;
@property (nonatomic) int64_t txBytes;
@property (nonatomic) int64_t appRxBytes;
@property (nonatomic) int64_t appTxBytes;
@property (nonatomic) NSString* _Nonnull relay;
@property (nonatomic) NSString* _Nonnull problem;
@property (nonatomic) NSString* _Nonnull network;
@end
@interface NimolinkTunnel : NSObject <goSeqRefInterface> {
}
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nullable instancetype)init:(id<NimolinkHost> _Nullable)host;
- (NSString* _Nonnull)diagnostics;
- (BOOL)networkChanged:(NSString* _Nullable)network error:(NSError* _Nullable* _Nullable)error;
- (BOOL)start:(NSString* _Nullable)config tunFd:(long)tunFd network:(NSString* _Nullable)network error:(NSError* _Nullable* _Nullable)error;
- (NimolinkStatus* _Nullable)status;
- (NSString* _Nonnull)statusJSON;
- (void)stop;
@end
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkCodeBadAddress;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkCodeClientInvalid;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkCodeConnectUnsupported;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkCodeHostStop;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkCodeInternal;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkCodeNASKeyChanged;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkCodeProtectFailed;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkCodeRelayStatus1;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkCodeRelayStatus2;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkCodeRelayUnsupported;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkCodeRepairRequired;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkCodeSTUNFailed;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkCodeTUNFailed;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkCodeTokenInvalid;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkCodeTokenRequired;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkErrorAlreadyStarted;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkErrorBadConfig;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkErrorBadNetwork;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkErrorBadTUN;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkErrorProtectFailed;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkKindConnectUnsupported;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkKindFirstHandshake;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkKindNASKeyChanged;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkKindProtectFailed;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkKindRelayUnavailable;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkKindRelayUnsupported;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkKindRepairRequired;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkKindStopped;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkKindWarning;
FOUNDATION_EXPORT const int64_t NimolinkLogDebug;
FOUNDATION_EXPORT const int64_t NimolinkLogError;
FOUNDATION_EXPORT const int64_t NimolinkLogInfo;
FOUNDATION_EXPORT const int64_t NimolinkLogWarn;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkNetworkCellular;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkNetworkEthernet;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkNetworkNone;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkNetworkOther;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkNetworkWifi;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkPathEndpoint;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkPathIPv6;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkPathLAN;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkPathModeAuto;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkPathModeDirect;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkPathModeRelay;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkPathRelay;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkPathSTUN;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkProblemDirectOff;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkProblemNASBusy;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkProblemNASKeyChanged;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkProblemNASTooOld;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkProblemNASUnreachable;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkProblemNoDirectPath;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkProblemNoNetwork;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkProblemNoRemote;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkProblemPathLost;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkProblemRateLimited;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkProblemRelayFailed;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkProblemRelayUnavailable;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkProblemStarting;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkRelayConnecting;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkRelayFailed;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkRelayOpen;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkRelayUnavailable;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkRelayUnsupported;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkStateEstablishing;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkStateReady;
FOUNDATION_EXPORT NSString* _Nonnull const NimolinkStateStopped;
FOUNDATION_EXPORT BOOL NimolinkCheckConfig(NSString* _Nullable config, NSError* _Nullable* _Nullable error);
FOUNDATION_EXPORT NimolinkKeyPair* _Nullable NimolinkGenerateKeyPair(NSError* _Nullable* _Nullable error);
FOUNDATION_EXPORT NimolinkTunnel* _Nullable NimolinkNewTunnel(id<NimolinkHost> _Nullable host);
FOUNDATION_EXPORT NimolinkSettings* _Nullable NimolinkTunnelSettings(NSString* _Nullable config, NSError* _Nullable* _Nullable error);
FOUNDATION_EXPORT NSString* _Nonnull NimolinkVersion(void);
@class NimolinkHost;
@interface NimolinkHost : NSObject <goSeqRefInterface, NimolinkHost> {
}
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (void)log:(long)level line:(NSString* _Nullable)line;
- (void)onEvent:(NimolinkEvent* _Nullable)e;
- (void)onStatus:(NimolinkStatus* _Nullable)s;
- (BOOL)protect:(long)fd;
- (NSString* _Nonnull)resolve:(NSString* _Nullable)host;
@end
```

## Java

```java
Compiled from "Nimolink.java"
public abstract class com.nimopc.nimolink.Nimolink {
  public static final java.lang.String CodeBadAddress;
  public static final java.lang.String CodeClientInvalid;
  public static final java.lang.String CodeConnectUnsupported;
  public static final java.lang.String CodeHostStop;
  public static final java.lang.String CodeInternal;
  public static final java.lang.String CodeNASKeyChanged;
  public static final java.lang.String CodeProtectFailed;
  public static final java.lang.String CodeRelayStatus1;
  public static final java.lang.String CodeRelayStatus2;
  public static final java.lang.String CodeRelayUnsupported;
  public static final java.lang.String CodeRepairRequired;
  public static final java.lang.String CodeSTUNFailed;
  public static final java.lang.String CodeTUNFailed;
  public static final java.lang.String CodeTokenInvalid;
  public static final java.lang.String CodeTokenRequired;
  public static final java.lang.String ErrorAlreadyStarted;
  public static final java.lang.String ErrorBadConfig;
  public static final java.lang.String ErrorBadNetwork;
  public static final java.lang.String ErrorBadTUN;
  public static final java.lang.String ErrorProtectFailed;
  public static final java.lang.String KindConnectUnsupported;
  public static final java.lang.String KindFirstHandshake;
  public static final java.lang.String KindNASKeyChanged;
  public static final java.lang.String KindProtectFailed;
  public static final java.lang.String KindRelayUnavailable;
  public static final java.lang.String KindRelayUnsupported;
  public static final java.lang.String KindRepairRequired;
  public static final java.lang.String KindStopped;
  public static final java.lang.String KindWarning;
  public static final long LogDebug;
  public static final long LogError;
  public static final long LogInfo;
  public static final long LogWarn;
  public static final java.lang.String NetworkCellular;
  public static final java.lang.String NetworkEthernet;
  public static final java.lang.String NetworkNone;
  public static final java.lang.String NetworkOther;
  public static final java.lang.String NetworkWifi;
  public static final java.lang.String PathEndpoint;
  public static final java.lang.String PathIPv6;
  public static final java.lang.String PathLAN;
  public static final java.lang.String PathModeAuto;
  public static final java.lang.String PathModeDirect;
  public static final java.lang.String PathModeRelay;
  public static final java.lang.String PathRelay;
  public static final java.lang.String PathSTUN;
  public static final java.lang.String ProblemDirectOff;
  public static final java.lang.String ProblemNASBusy;
  public static final java.lang.String ProblemNASKeyChanged;
  public static final java.lang.String ProblemNASTooOld;
  public static final java.lang.String ProblemNASUnreachable;
  public static final java.lang.String ProblemNoDirectPath;
  public static final java.lang.String ProblemNoNetwork;
  public static final java.lang.String ProblemNoRemote;
  public static final java.lang.String ProblemPathLost;
  public static final java.lang.String ProblemRateLimited;
  public static final java.lang.String ProblemRelayFailed;
  public static final java.lang.String ProblemRelayUnavailable;
  public static final java.lang.String ProblemStarting;
  public static final java.lang.String RelayConnecting;
  public static final java.lang.String RelayFailed;
  public static final java.lang.String RelayOpen;
  public static final java.lang.String RelayUnavailable;
  public static final java.lang.String RelayUnsupported;
  public static final java.lang.String StateEstablishing;
  public static final java.lang.String StateReady;
  public static final java.lang.String StateStopped;
  public static void touch();
  public static native void checkConfig(java.lang.String) throws java.lang.Exception;
  public static native com.nimopc.nimolink.KeyPair generateKeyPair() throws java.lang.Exception;
  public static native com.nimopc.nimolink.Tunnel newTunnel(com.nimopc.nimolink.Host);
  public static native com.nimopc.nimolink.Settings tunnelSettings(java.lang.String) throws java.lang.Exception;
  public static native java.lang.String version();
  static {};
}
Compiled from "Tunnel.java"
public final class com.nimopc.nimolink.Tunnel implements go.Seq$Proxy {
  public final int incRefnum();
  public com.nimopc.nimolink.Tunnel(com.nimopc.nimolink.Host);
  com.nimopc.nimolink.Tunnel(int);
  public native java.lang.String diagnostics();
  public native void networkChanged(java.lang.String) throws java.lang.Exception;
  public native void start(java.lang.String, long, java.lang.String) throws java.lang.Exception;
  public native com.nimopc.nimolink.Status status();
  public native java.lang.String statusJSON();
  public native void stop();
  public boolean equals(java.lang.Object);
  public int hashCode();
  public java.lang.String toString();
  static {};
}
Compiled from "Host.java"
public interface com.nimopc.nimolink.Host {
  public abstract void log(long, java.lang.String);
  public abstract void onEvent(com.nimopc.nimolink.Event);
  public abstract void onStatus(com.nimopc.nimolink.Status);
  public abstract boolean protect(long);
  public abstract java.lang.String resolve(java.lang.String);
}
Compiled from "Settings.java"
public final class com.nimopc.nimolink.Settings implements go.Seq$Proxy {
  public final int incRefnum();
  com.nimopc.nimolink.Settings(int);
  public com.nimopc.nimolink.Settings();
  public final native java.lang.String getAddress();
  public final native void setAddress(java.lang.String);
  public final native long getPrefixLength();
  public final native void setPrefixLength(long);
  public final native java.lang.String getSubnetMask();
  public final native void setSubnetMask(java.lang.String);
  public final native java.lang.String getRoute();
  public final native void setRoute(java.lang.String);
  public final native long getMTU();
  public final native void setMTU(long);
  public final native java.lang.String getNASAddress();
  public final native void setNASAddress(java.lang.String);
  public boolean equals(java.lang.Object);
  public int hashCode();
  public java.lang.String toString();
  static {};
}
Compiled from "Status.java"
public final class com.nimopc.nimolink.Status implements go.Seq$Proxy {
  public final int incRefnum();
  com.nimopc.nimolink.Status(int);
  public com.nimopc.nimolink.Status();
  public final native java.lang.String getState();
  public final native void setState(java.lang.String);
  public final native long getStateSinceMs();
  public final native void setStateSinceMs(long);
  public final native java.lang.String getPath();
  public final native void setPath(java.lang.String);
  public final native java.lang.String getEndpoint();
  public final native void setEndpoint(java.lang.String);
  public final native long getLastHandshakeMs();
  public final native void setLastHandshakeMs(long);
  public final native long getFirstHandshakeAfterMs();
  public final native void setFirstHandshakeAfterMs(long);
  public final native long getRxBytes();
  public final native void setRxBytes(long);
  public final native long getTxBytes();
  public final native void setTxBytes(long);
  public final native long getAppRxBytes();
  public final native void setAppRxBytes(long);
  public final native long getAppTxBytes();
  public final native void setAppTxBytes(long);
  public final native java.lang.String getRelay();
  public final native void setRelay(java.lang.String);
  public final native java.lang.String getProblem();
  public final native void setProblem(java.lang.String);
  public final native java.lang.String getNetwork();
  public final native void setNetwork(java.lang.String);
  public boolean equals(java.lang.Object);
  public int hashCode();
  public java.lang.String toString();
  static {};
}
Compiled from "Event.java"
public final class com.nimopc.nimolink.Event implements go.Seq$Proxy {
  public final int incRefnum();
  com.nimopc.nimolink.Event(int);
  public com.nimopc.nimolink.Event();
  public final native java.lang.String getKind();
  public final native void setKind(java.lang.String);
  public final native java.lang.String getCode();
  public final native void setCode(java.lang.String);
  public final native java.lang.String getMessage();
  public final native void setMessage(java.lang.String);
  public final native boolean getFatal();
  public final native void setFatal(boolean);
  public final native long getAtMs();
  public final native void setAtMs(long);
  public final native java.lang.String getPath();
  public final native void setPath(java.lang.String);
  public final native java.lang.String getEndpoint();
  public final native void setEndpoint(java.lang.String);
  public final native long getElapsedMs();
  public final native void setElapsedMs(long);
  public boolean equals(java.lang.Object);
  public int hashCode();
  public java.lang.String toString();
  static {};
}
Compiled from "KeyPair.java"
public final class com.nimopc.nimolink.KeyPair implements go.Seq$Proxy {
  public final int incRefnum();
  com.nimopc.nimolink.KeyPair(int);
  public com.nimopc.nimolink.KeyPair();
  public final native java.lang.String getPrivateKey();
  public final native void setPrivateKey(java.lang.String);
  public final native java.lang.String getPublicKey();
  public final native void setPublicKey(java.lang.String);
  public boolean equals(java.lang.Object);
  public int hashCode();
  public java.lang.String toString();
  static {};
}
```
