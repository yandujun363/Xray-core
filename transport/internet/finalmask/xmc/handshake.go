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

// parseIntentionHost splits a ClientIntentionPacket host at the first '?' and
// returns the value of the connection id property (_id), keeping the last
// duplicate like Java's QueryProperties. Other query properties are decoded
// only so a malformed escape still fails the way URLDecoder does; they are not
// retained or re-serialized.
func parseIntentionHost(raw string) (host, connectionID string, err error) {
	host = raw
	query := ""
	if start := strings.IndexByte(raw, handshakeQueryStart); start >= 0 {
		host = raw[:start]
		query = raw[start+1:]
	}
	if query == "" {
		return host, "", nil
	}

	for _, part := range strings.Split(query, string(handshakeQuerySeparator)) {
		rawKey, rawValue, hasValue := strings.Cut(part, string(handshakeQueryAssign))
		key, decodeErr := decodeQueryComponent(rawKey)
		if decodeErr != nil {
			return "", "", fmt.Errorf("handshake query key %q: %w", rawKey, decodeErr)
		}
		value := ""
		if hasValue {
			value, decodeErr = decodeQueryComponent(rawValue)
			if decodeErr != nil {
				return "", "", fmt.Errorf("handshake query value %q: %w", rawValue, decodeErr)
			}
		}
		if key == handshakeKeyID {
			connectionID = value
		}
	}
	return host, connectionID, nil
}

// formatClientHandshakeHost turns the configured Minecraft hostname into the
// string a vanilla 26.4+ client writes in ClientIntentionPacket. Only the
// client-side "<id>@<host>" form is supported; arbitrary query parameters are
// not parsed or forwarded. Earlier protocol rows send the configured host
// unchanged.
func formatClientHandshakeHost(input string, protocol protocolVersion) (string, error) {
	if !protocol.loginX25519 {
		if err := validateHandshakeHost(input, protocol.handshakeHostMaxLength); err != nil {
			return "", err
		}
		return input, nil
	}

	host := input
	connectionID := ""
	hasConnectionID := false
	if separator := strings.IndexByte(input, '@'); separator >= 0 {
		connectionID = input[:separator]
		host = input[separator+1:]
		hasConnectionID = true
	}
	if host == "" {
		return "", fmt.Errorf("empty handshake host")
	}
	if strings.ContainsAny(host, "@?") {
		return "", fmt.Errorf("invalid handshake host %q: use <id>@<host> to set the connection id", host)
	}

	formatted := host
	if hasConnectionID {
		formatted += "?" + handshakeKeyID
		if connectionID != "" {
			formatted += "=" + encodeQueryComponent(connectionID)
		}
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
