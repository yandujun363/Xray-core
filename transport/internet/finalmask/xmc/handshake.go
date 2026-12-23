package xmc

import (
	"fmt"
	"net/url"
	"strings"
	"unicode/utf16"
)

const (
	handshakeQueryStart       = '?'
	handshakeQuerySeparator   = '&'
	handshakeQueryAssign      = '='
	handshakeKeyID            = "_id"
	handshakeHostUTF8MaxBytes = 3
)

// queryProperties mirrors Minecraft 26.4's QueryProperties: a list of
// URL-encoded key/value pairs separated by '&'. Duplicate keys keep the last
// value, an entry without '=' has an empty value, and URLDecoder semantics
// apply ('+' is a space, percent escapes are UTF-8).
type queryProperty struct {
	key   string
	value string
}

type queryProperties struct {
	entries []queryProperty
}

func decodeQueryComponent(value string) (string, error) {
	decoded, err := url.QueryUnescape(value)
	if err != nil {
		return "", err
	}
	return decoded, nil
}

// encodeQueryComponent matches Java URLEncoder.encode(value, UTF_8): ASCII
// alphanumerics and ".", "-", "*", "_" remain, space becomes '+', everything
// else is percent-encoded as uppercase UTF-8 bytes.
func encodeQueryComponent(value string) string {
	var builder strings.Builder
	for i := 0; i < len(value); i++ {
		b := value[i]
		switch {
		case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9',
			b == '.', b == '-', b == '*', b == '_':
			builder.WriteByte(b)
		case b == ' ':
			builder.WriteByte('+')
		default:
			const hex = "0123456789ABCDEF"
			builder.WriteByte('%')
			builder.WriteByte(hex[b>>4])
			builder.WriteByte(hex[b&0x0f])
		}
	}
	return builder.String()
}

func parseQueryProperties(flat string) (queryProperties, error) {
	if flat == "" {
		return queryProperties{}, nil
	}
	parts := strings.Split(flat, string(handshakeQuerySeparator))
	entries := make([]queryProperty, 0, len(parts))
	positions := make(map[string]int, len(parts))
	for _, part := range parts {
		rawKey, rawValue, hasValue := strings.Cut(part, string(handshakeQueryAssign))
		key, err := decodeQueryComponent(rawKey)
		if err != nil {
			return queryProperties{}, fmt.Errorf("handshake query key %q: %w", rawKey, err)
		}
		value := ""
		if hasValue {
			value, err = decodeQueryComponent(rawValue)
			if err != nil {
				return queryProperties{}, fmt.Errorf("handshake query value %q: %w", rawValue, err)
			}
		}
		if position, found := positions[key]; found {
			entries[position].value = value
			continue
		}
		positions[key] = len(entries)
		entries = append(entries, queryProperty{key: key, value: value})
	}
	return queryProperties{entries: entries}, nil
}

func (q queryProperties) get(key string) (string, bool) {
	for _, entry := range q.entries {
		if entry.key == key {
			return entry.value, true
		}
	}
	return "", false
}

func (q queryProperties) with(key, value string) queryProperties {
	entries := append([]queryProperty(nil), q.entries...)
	for i := range entries {
		if entries[i].key == key {
			entries[i].value = value
			return queryProperties{entries: entries}
		}
	}
	return queryProperties{entries: append(entries, queryProperty{key: key, value: value})}
}

func (q queryProperties) asMap() map[string]string {
	result := make(map[string]string, len(q.entries))
	for _, entry := range q.entries {
		result[entry.key] = entry.value
	}
	return result
}

func (q queryProperties) asString() string {
	if len(q.entries) == 0 {
		return ""
	}
	var builder strings.Builder
	for i, entry := range q.entries {
		if i > 0 {
			builder.WriteByte(handshakeQuerySeparator)
		}
		builder.WriteString(encodeQueryComponent(entry.key))
		if entry.value != "" {
			builder.WriteByte(handshakeQueryAssign)
			builder.WriteString(encodeQueryComponent(entry.value))
		}
	}
	return builder.String()
}

// intentionHost is the parsed form of ClientIntentionPacket's host field.
// Minecraft splits at the first '?' on the server; the client input side uses
// the last '?' and then the first '@' (see formatClientHandshakeHost).
type intentionHost struct {
	host  string
	query string
}

func parseIntentionHost(raw string) intentionHost {
	if start := strings.IndexByte(raw, handshakeQueryStart); start >= 0 {
		return intentionHost{host: raw[:start], query: raw[start+1:]}
	}
	return intentionHost{host: raw}
}

func (h intentionHost) properties() (queryProperties, error) {
	return parseQueryProperties(h.query)
}

// formatClientHandshakeHost turns the configured Minecraft hostname into the
// string a vanilla 26.4+ client writes in ClientIntentionPacket. It supports
// the client-side "<id>@<host>" input and "?key=value&..." query properties.
// XMC does not perform SRV resolution, so "_o" and other parameters are taken
// as configured rather than synthesized.
func formatClientHandshakeHost(input string, protocol protocolVersion) (string, error) {
	if !protocol.loginX25519 {
		if err := validateHandshakeHost(input, protocol.handshakeHostMaxLength); err != nil {
			return "", err
		}
		return input, nil
	}

	host := input
	properties := queryProperties{}
	if start := strings.LastIndexByte(host, handshakeQueryStart); start >= 0 {
		parsed, err := parseQueryProperties(host[start+1:])
		if err != nil {
			return "", fmt.Errorf("handshake query: %w", err)
		}
		properties = parsed
		host = host[:start]
	}
	if separator := strings.IndexByte(host, '@'); separator >= 0 {
		properties = properties.with(handshakeKeyID, host[:separator])
		host = host[separator+1:]
	}
	if host == "" {
		return "", fmt.Errorf("empty handshake host")
	}
	if strings.ContainsRune(host, '@') {
		return "", fmt.Errorf("invalid handshake host %q", host)
	}
	formatted := host
	if query := properties.asString(); query != "" {
		formatted += "?" + query
	}
	if err := validateHandshakeHost(formatted, protocol.handshakeHostMaxLength); err != nil {
		return "", err
	}
	return formatted, nil
}

// validateHandshakeHost applies stringUtf8's limits: Java String.length()
// (UTF-16 code units) at most maxChars, and at most 3 UTF-8 bytes per
// character. Minecraft 26.4 raised maxChars from 255 to 1024.
func validateHandshakeHost(host string, maxChars int) error {
	if maxChars <= 0 {
		return nil
	}
	if len(host) > maxChars*handshakeHostUTF8MaxBytes {
		return fmt.Errorf("handshake host encoded length %d exceeds %d", len(host), maxChars*handshakeHostUTF8MaxBytes)
	}
	if units := len(utf16.Encode([]rune(host))); units > maxChars {
		return fmt.Errorf("handshake host length %d exceeds %d characters", units, maxChars)
	}
	return nil
}

// allowedConnectionIDs mirrors vanilla's allowed-connection-ids property: the
// configured string is split on commas, entries are trimmed and empty entries
// are ignored, and an exact match is required. An empty configuration string
// disables the check; a non-empty string with no usable entries still enables
// it and therefore rejects every connection, as vanilla does.
type allowedConnectionIDs struct {
	enabled bool
	ids     map[string]struct{}
}

func parseAllowedConnectionIDs(value string) allowedConnectionIDs {
	allowed := allowedConnectionIDs{enabled: value != ""}
	if !allowed.enabled {
		return allowed
	}
	allowed.ids = make(map[string]struct{})
	for _, entry := range strings.Split(value, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		allowed.ids[entry] = struct{}{}
	}
	return allowed
}

func (a allowedConnectionIDs) allows(id string) bool {
	if !a.enabled {
		return true
	}
	_, ok := a.ids[id]
	return ok
}
