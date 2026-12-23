package xmc

import (
	"bytes"
	"strings"
	"testing"
)

func TestParseIntentionHostConnectionID(t *testing.T) {
	for name, tc := range map[string]struct {
		raw     string
		host    string
		id      string
		wantErr bool
	}{
		"plain":           {"example.com", "example.com", "", false},
		"id":              {"example.com?_id=id1", "example.com", "id1", false},
		"duplicate":       {"example.com?_id=old&x=1&_id=new", "example.com", "new", false},
		"encoded_key":     {"example.com?%5Fid=a%2Db", "example.com", "a-b", false},
		"plus":            {"example.com?_id=a+b", "example.com", "a b", false},
		"empty_value":     {"example.com?_id=", "example.com", "", false},
		"no_equals":       {"example.com?_id", "example.com", "", false},
		"other_only":      {"example.com?foo=bar", "example.com", "", false},
		"flag_then_id":    {"example.com?flag&_id=id1", "example.com", "id1", false},
		"empty_query":     {"example.com?", "example.com", "", false},
		"bad_other_value": {"example.com?_id=id1&bad=%zz", "", "", true},
		"bad_id_value":    {"example.com?_id=%zz", "", "", true},
	} {
		t.Run(name, func(t *testing.T) {
			host, id, err := parseIntentionHost(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parse %q succeeded with host=%q id=%q", tc.raw, host, id)
				}
				return
			}
			if err != nil {
				t.Fatalf("parse %q: %v", tc.raw, err)
			}
			if host != tc.host || id != tc.id {
				t.Fatalf("parse %q = (%q, %q), want (%q, %q)", tc.raw, host, id, tc.host, tc.id)
			}
		})
	}
}

func TestFormatClientHandshakeHost(t *testing.T) {
	protocol264, _ := protocolVersionByNumber(778)
	protocol263, _ := protocolVersionByNumber(777)

	for name, tc := range map[string]struct {
		host string
		want string
	}{
		"plain":      {"example.com", "example.com"},
		"id":         {"player@example.com", "example.com?_id=player"},
		"empty_id":   {"@example.com", "example.com?_id"},
		"id_encoded": {"a b+c@example.com", "example.com?_id=a+b%2Bc"},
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
	for _, legacy := range []string{"player@example.com?foo=bar", "player@example.com"} {
		if got, err := formatClientHandshakeHost(legacy, protocol263); err != nil || got != legacy {
			t.Fatalf("26.3 handshake host = %q, err = %v, want %q unchanged", got, err, legacy)
		}
	}

	for _, invalid := range []string{
		"player@",
		"a@b@example.com",
		"example.com?foo=bar",
		"player@example.com?foo=bar",
	} {
		if _, err := formatClientHandshakeHost(invalid, protocol264); err == nil {
			t.Fatalf("host %q was accepted", invalid)
		}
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
		"26.4_1024_ascii":  {protocol264, strings.Repeat("a", 1024), true},
		"26.4_1025_ascii":  {protocol264, strings.Repeat("a", 1025), false},
		"26.4_1024_3byte":  {protocol264, strings.Repeat("中", 1024), true},
		"26.4_1025_3byte":  {protocol264, strings.Repeat("中", 1025), false},
		"26.3_255_ascii":   {protocol263, strings.Repeat("a", 255), true},
		"26.3_256_ascii":   {protocol263, strings.Repeat("a", 256), false},
		"26.4_1024_astral": {protocol264, strings.Repeat("😀", 512), true},
		"26.4_513_astral":  {protocol264, strings.Repeat("😀", 513), false},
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
				"player@example.com",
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
			want := "example.com?_id=player"
			if string(serverAddress) != want {
				t.Fatalf("client handshake host = %q, want %q", serverAddress, want)
			}
		})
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
				t, protocol, password, password, "allowed-b@example.com", "allowed-a, allowed-b",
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
