package nimolink

import (
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

var tunnelNet = netip.MustParsePrefix("100.91.200.0/24")

func prefixes(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

// Every rule of design §3.4 drops an address.
func TestParseNetworkFilters(t *testing.T) {
	nw, err := parseNetwork(`{"kind":"wifi","addresses":[
		{"addr":"127.0.0.1/8"},
		{"addr":"169.254.3.4/16"},
		{"addr":"fe80::1%wlan0/64","iface":"wlan0"},
		{"addr":"0.0.0.0/0"},
		{"addr":"100.91.200.2/24"},
		{"addr":"10.8.0.2/24","iface":"utun3"},
		{"addr":"10.9.0.2/24","iface":"tun0"},
		{"addr":"10.10.0.2/24","iface":"ipsec0"},
		{"addr":"10.11.0.2/24","iface":"ppp0"},
		{"addr":"ff02::1/16"},
		{"addr":"2408:8456::1a%wlan0/64","iface":"wlan0"}
	]}`, tunnelNet)
	if err != nil {
		t.Fatal(err)
	}
	if want := prefixes("2408:8456::1a/64"); !reflect.DeepEqual(nw.Prefixes, want) {
		t.Fatalf("kept %v, want %v", nw.Prefixes, want)
	}
	if nw.Kind != "wifi" || len(nw.Warnings) != 0 {
		t.Fatalf("kind %q, warnings %v", nw.Kind, nw.Warnings)
	}
}

// IPv4 first, at most six.
func TestParseNetworkOrderAndCap(t *testing.T) {
	var addrs []string
	for i := 1; i <= 5; i++ {
		addrs = append(addrs, fmt.Sprintf(`{"addr":"2408:8456::%d/64"}`, i))
	}
	for i := 1; i <= 3; i++ {
		addrs = append(addrs, fmt.Sprintf(`{"addr":"192.168.%d.5/24"}`, i))
	}
	nw, err := parseNetwork(`{"kind":"wifi","addresses":[`+strings.Join(addrs, ",")+`]}`, tunnelNet)
	if err != nil {
		t.Fatal(err)
	}
	if len(nw.Prefixes) != 6 {
		t.Fatalf("%d addresses, want 6: %v", len(nw.Prefixes), nw.Prefixes)
	}
	for i, p := range nw.Prefixes {
		if p.Addr().Is4() != (i < 3) {
			t.Fatalf("order %v: IPv4 first", nw.Prefixes)
		}
	}
}

func TestParseNetworkLenient(t *testing.T) {
	nw, err := parseNetwork(`{"kind":"cellular","addresses":[{"addr":"nonsense","iface":"pdp_ip0"},{"addr":"192.168.1.5"},{"addr":"10.2.3.4/24"}]}`, tunnelNet)
	if err != nil {
		t.Fatal(err)
	}
	if want := prefixes("192.168.1.5/32", "10.2.3.4/24"); !reflect.DeepEqual(nw.Prefixes, want) {
		t.Fatalf("kept %v, want %v", nw.Prefixes, want)
	}
	if len(nw.Warnings) != 1 || !strings.Contains(nw.Warnings[0], "nonsense") {
		t.Fatalf("warnings %v", nw.Warnings)
	}
	for _, bad := range []string{`{"kind":`, `[1,2]`, `{"addresses":{"addr":"1.2.3.4/8"}}`} {
		if _, err := parseNetwork(bad, tunnelNet); err == nil || !strings.HasPrefix(err.Error(), ErrorBadNetwork+": ") {
			t.Errorf("%s: %v", bad, err)
		}
	}
	// No network JSON at all: nothing known, no error.
	if nw, err := parseNetwork("", tunnelNet); err != nil || len(nw.Prefixes) != 0 || nw.Kind != "" {
		t.Fatalf("empty: %+v %v", nw, err)
	}
}

// Review Focus 5: on iOS without addresses the library reads the
// interfaces, its own utun among them, and filters alike.
func TestSelfReadFiltersOwnTunnel(t *testing.T) {
	read := func() ([]rawAddr, error) {
		return []rawAddr{
			{Addr: "100.91.200.2/24", Iface: "utun5"},
			{Addr: "fe80::1/64", Iface: "utun2"},
			{Addr: "192.168.1.5/24", Iface: "en0"},
			{Addr: "10.2.3.4/32", Iface: "pdp_ip0"},
		}, nil
	}
	got := localAddrs(network{Kind: "wifi"}, "ios", read, tunnelNet)
	if want := prefixes("192.168.1.5/24", "10.2.3.4/32"); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	// Addresses given: they are used, the interfaces are not read.
	given := network{Kind: "wifi", Prefixes: prefixes("192.168.43.5/24")}
	if got := localAddrs(given, "ios", func() ([]rawAddr, error) { t.Fatal("read"); return nil, nil }, tunnelNet); !reflect.DeepEqual(got, given.Prefixes) {
		t.Fatalf("given: %v", got)
	}
}

func TestEmptyAddressesAndroid(t *testing.T) {
	read := func() ([]rawAddr, error) { t.Fatal("Android must not read interfaces"); return nil, nil }
	if got := localAddrs(network{Kind: "wifi"}, "android", read, tunnelNet); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}
