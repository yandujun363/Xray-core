package xmc

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestHandshakeQueryProperties(t *testing.T) {
	properties, err := parseQueryProperties("a=1&a=2&empty&space=a+b&pct=%E4%B8%AD&star=*&tilde=~&colon=a%3Ab")
	if err != nil {
		t.Fatalf("parse query: %v", err)
	}
	values := properties.asMap()
	want := map[string]string{
		"a":     "2",
		"empty": "",
		"space": "a b",
		"pct":   "中",
		"star":  "*",
		"tilde": "~",
		"colon": "a:b",
	}
	if len(values) != len(want) {
		t.Fatalf("query map = %+v, want %+v", values, want)
	}
	for key, wantValue := range want {
		if got, ok := values[key]; !ok || got != wantValue {
			t.Errorf("query[%q] = %q (present=%v), want %q", key, got, ok, wantValue)
		}
	}
	if got := properties.asString(); got != "a=2&empty&space=a+b&pct=%E4%B8%AD&star=*&tilde=%7E&colon=a%3Ab" {
		t.Errorf("query serialization = %q", got)
	}

	if _, err := parseQueryProperties("bad=%zz"); err == nil {
		t.Fatal("invalid percent escape was accepted")
	}
	if empty, err := parseQueryProperties(""); err != nil || len(empty.entries) != 0 {
		t.Fatalf("empty query = %+v, err = %v", empty, err)
	}
}

func TestHandshakeIntentionHost(t *testing.T) {
	parsed := parseIntentionHost("example.com?_id=id1&_o=orig.example:25565&flag")
	if parsed.host != "example.com" {
		t.Fatalf("host = %q, want example.com", parsed.host)
	}
	properties, err := parsed.properties()
	if err != nil {
		t.Fatalf("parse properties: %v", err)
	}
	for key, want := range map[string]string{
		"_id":  "id1",
		"_o":   "orig.example:25565",
		"flag": "",
	} {
		if got, ok := properties.get(key); !ok || got != want {
			t.Errorf("property %q = %q (present=%v), want %q", key, got, ok, want)
		}
	}
	if got := properties.asString(); got != "_id=id1&_o=orig.example%3A25565&flag" {
		t.Errorf("properties serialization = %q", got)
	}

	plain := parseIntentionHost("example.com")
	if plain.host != "example.com" || plain.query != "" {
		t.Fatalf("plain host = %+v", plain)
	}
}

func TestFormatClientHandshakeHost(t *testing.T) {
	protocol264, _ := protocolVersionByNumber(778)
	protocol263, _ := protocolVersionByNumber(777)

	for name, tc := range map[string]struct {
		host string
		want string
	}{
		"plain":        {"example.com", "example.com"},
		"id":           {"player@example.com", "example.com?_id=player"},
		"id_override":  {"player@example.com?foo=bar&_id=old&_o=orig:25565", "example.com?foo=bar&_id=player&_o=orig%3A25565"},
		"query":        {"example.com?a=1&a=2&empty&space=a+b", "example.com?a=2&empty&space=a+b"},
		"manual_owner": {"example.com?_o=proxy.example:25565", "example.com?_o=proxy.example%3A25565"},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := formatClientHandshakeHost(tc.host, protocol264)
			if err != nil {
				t.Fatalf("format host: %v", err)
			}
			if got != tc.want {
				t.Fatalf("formatted host = %q, want %q", got, tc.want)
			}
		})
	}

	// Before 26.4 the host syntax was not extended, so the configured value is
	// sent as-is.
	legacy := "player@example.com?foo=bar"
	if got, err := formatClientHandshakeHost(legacy, protocol263); err != nil || got != legacy {
		t.Fatalf("26.3 handshake host = %q, err = %v, want unchanged", got, err)
	}

	if _, err := formatClientHandshakeHost("example.com?bad=%zz", protocol264); err == nil {
		t.Fatal("invalid query escape was accepted")
	}
	if _, err := formatClientHandshakeHost("player@", protocol264); err == nil {
		t.Fatal("empty host was accepted")
	}
}

func TestHandshakeHostLimits(t *testing.T) {
	protocol264, _ := protocolVersionByNumber(779)
	protocol263, _ := protocolVersionByNumber(777)

	for name, tc := range map[string]struct {
		protocol protocolVersion
		host     string
		valid    bool
	}{
		"26.4_1024_ascii":     {protocol264, strings.Repeat("a", 1024), true},
		"26.4_1025_ascii":     {protocol264, strings.Repeat("a", 1025), false},
		"26.4_1024_3byte":     {protocol264, strings.Repeat("中", 1024), true},
		"26.4_1025_3byte":     {protocol264, strings.Repeat("中", 1025), false},
		"26.3_255_ascii":      {protocol263, strings.Repeat("a", 255), true},
		"26.3_256_ascii":      {protocol263, strings.Repeat("a", 256), false},
		"26.4_1024_astral":    {protocol264, strings.Repeat("😀", 512), true},
		"26.4_513_astral":     {protocol264, strings.Repeat("😀", 513), false},
		"26.4_query_too_long": {protocol264, "example.com?" + strings.Repeat("a", 1024), false},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := formatClientHandshakeHost(tc.host, tc.protocol)
			if tc.valid {
				if err != nil {
					t.Fatalf("host rejected: %v", err)
				}
				if got != tc.host {
					t.Fatalf("host = %q, want %q", got, tc.host)
				}
			} else if err == nil {
				t.Fatalf("host of length %d was accepted", len(tc.host))
			}
		})
	}
}

func TestClientWrites26_4HandshakeHost(t *testing.T) {
	for _, number := range []Varint{778, 779} {
		protocol, _ := protocolVersionByNumber(number)
		t.Run(protocol.name, func(t *testing.T) {
			clientErr, serverErr, recorded := runTestLoginWithHost(
				t,
				protocol,
				"correct-horse-battery-staple",
				"correct-horse-battery-staple",
				"player@example.com?foo=bar&_id=old&_o=orig.example:25565",
			)
			if clientErr != nil || serverErr != nil {
				t.Fatalf("login failed: client=%v server=%v", clientErr, serverErr)
			}
			reader := bytes.NewReader(recorded)
			pkt, err := readPacket(reader)
			if err != nil {
				t.Fatalf("read handshake packet: %v", err)
			}
			if pkt.packetID != handshakeServerboundIntention {
				t.Fatalf("handshake packet id = 0x%02x", pkt.packetID)
			}
			var (
				protocolNumber Varint
				serverAddress  String
				serverPort     UnsignedShort
				nextState      Varint
			)
			if err := pkt.readFields(&protocolNumber, &serverAddress, &serverPort, &nextState); err != nil {
				t.Fatalf("read handshake fields: %v", err)
			}
			want := "example.com?foo=bar&_id=player&_o=orig.example%3A25565"
			if string(serverAddress) != want {
				t.Fatalf("client handshake host = %q, want %q", serverAddress, want)
			}
		})
	}
}

func TestServerStoresParsedHandshakeHost(t *testing.T) {
	protocol, _ := protocolVersionByNumber(779)
	profile := testLoginProfile()
	clientSide, serverSide := net.Pipe()
	server, err := wrapConnServer(
		context.Background(),
		serverSide,
		protocol,
		[]loginProfile{profile},
		"correct-horse-battery-staple",
		nil,
		nil,
		nil,
		nil,
		nil,
		"",
		DefaultDataChannel,
		DefaultPaddingChannel,
	)
	if err != nil {
		t.Fatalf("wrap server conn: %v", err)
	}
	server.handshakeWindow = time.Second
	done := make(chan error, 1)
	go func() {
		done <- server.handshake()
	}()

	protocolNumber := protocol.number
	serverAddress := String("example.com?_id=id1&_o=orig.example:25565&flag")
	serverPort := UnsignedShort(25565)
	nextState := Varint(2)
	if err := writePacket(clientSide, handshakeServerboundIntention, &protocolNumber, &serverAddress, &serverPort, &nextState); err != nil {
		t.Fatalf("write handshake: %v", err)
	}
	_ = clientSide.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("server handshake did not finish")
	}
	_ = server.Close()

	if server.handshakeHost.host != "example.com" {
		t.Fatalf("stored host = %q, want example.com", server.handshakeHost.host)
	}
	properties, err := server.handshakeHost.properties()
	if err != nil {
		t.Fatalf("parse stored properties: %v", err)
	}
	for key, want := range map[string]string{
		"_id":  "id1",
		"_o":   "orig.example:25565",
		"flag": "",
	} {
		if got, ok := properties.get(key); !ok || got != want {
			t.Errorf("stored property %q = %q (present=%v), want %q", key, got, ok, want)
		}
	}
}

func TestAllowedConnectionIDs(t *testing.T) {
	disabled := parseAllowedConnectionIDs("")
	if disabled.enabled || !disabled.allows("") || !disabled.allows("anything") {
		t.Fatal("empty allowed-connection-ids must allow every id")
	}

	allowed := parseAllowedConnectionIDs("allowed-a, allowed-b ,, ")
	if !allowed.enabled {
		t.Fatal("configured allowed-connection-ids was treated as disabled")
	}
	for _, id := range []string{"allowed-a", "allowed-b"} {
		if !allowed.allows(id) {
			t.Errorf("id %q should be allowed", id)
		}
	}
	for _, id := range []string{"", "ALLOWED-A", "allowed-a ", "other"} {
		if allowed.allows(id) {
			t.Errorf("id %q should be rejected", id)
		}
	}

	// Vanilla checks whether the raw property string is empty; a non-empty
	// string that contains no usable entries therefore rejects everything.
	emptyList := parseAllowedConnectionIDs(" , , ")
	if !emptyList.enabled || emptyList.allows("") || emptyList.allows("anything") {
		t.Fatal("non-empty allowed-connection-ids with only empty entries must reject every id")
	}
}

func TestAllowedConnectionIDsHandshake(t *testing.T) {
	const password = "correct-horse-battery-staple"
	for _, number := range []Varint{778, 779} {
		protocol, _ := protocolVersionByNumber(number)
		t.Run(protocol.name, func(t *testing.T) {
			clientErr, serverErr, _ := runTestLoginWithOptions(
				t, protocol, password, password, "allowed-b@example.com?x=1", "allowed-a, allowed-b",
			)
			if clientErr != nil || serverErr != nil {
				t.Fatalf("allowed id login failed: client=%v server=%v", clientErr, serverErr)
			}

			for name, hostname := range map[string]string{
				"wrong_id": "other@example.com",
				"missing":  "example.com",
			} {
				t.Run(name, func(t *testing.T) {
					clientErr, serverErr, _ := runTestLoginWithOptions(
						t, protocol, password, password, hostname, "allowed-a, allowed-b",
					)
					if serverErr == nil || !strings.Contains(serverErr.Error(), "connection id not allowed") {
						t.Fatalf("server error = %v, want connection id not allowed", serverErr)
					}
					if clientErr == nil {
						t.Fatal("client login unexpectedly succeeded")
					}
				})
			}
		})
	}

	// 26.3 has no allowed-connection-ids property and no query property
	// parsing, so the setting is ignored there.
	legacy, _ := protocolVersionByNumber(777)
	clientErr, serverErr, _ := runTestLoginWithOptions(
		t, legacy, password, password, "legacy.example", "allowed-a",
	)
	if clientErr != nil || serverErr != nil {
		t.Fatalf("26.3 login should ignore allowed-connection-ids: client=%v server=%v", clientErr, serverErr)
	}
}
