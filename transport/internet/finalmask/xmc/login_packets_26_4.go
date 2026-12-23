package xmc

import (
	"bytes"
	"encoding/asn1"
	"fmt"
	"io"
	"strings"
	"unicode/utf16"
)

// The 26.4 login listener dispatches serverbound login packets by id and
// decodes the whole packet before the handler checks the login state. When the
// codec fails, Connection.exceptionCaught sends the generic "Internal
// Exception" Login Disconnect with the decoder's message; when the codec
// succeeds but the handler rejects the state, the disconnect carries the
// handler's IllegalStateException. The probe-visible strings below are the
// exact Java texts, so the mask has to classify a packet before answering.
type loginPacketMeta264 struct {
	// name is the Identifier path of the packet type, used in
	// "Failed to decode packet 'serverbound/minecraft:<name>'".
	name string
	// className is the packet record/class simple name, used in the
	// "Packet ... was larger than I expected" message.
	className string
}

var serverboundLoginPackets264 = map[int]loginPacketMeta264{
	0x00: {name: "hello", className: "ServerboundHelloPacket"},
	0x01: {name: "key", className: "ServerboundKeyPacket"},
	0x02: {name: "custom_query_answer", className: "ServerboundCustomQueryAnswerPacket"},
	0x03: {name: "login_acknowledged", className: "ServerboundLoginAcknowledgedPacket"},
	0x04: {name: "cookie_response", className: "ServerboundCookieResponsePacket"},
	0x05: {name: "options_applied", className: "ServerboundOptionsAppliedPacket"},
}

type loginPacketDecodeResult int

const (
	loginPacketDecodeOK loginPacketDecodeResult = iota
	loginPacketDecodeFieldError
	loginPacketDecodeExtraBytes
	loginPacketDecodeUnknownID
)

type xdhKeyKind int

const (
	xdhKeyInvalid xdhKeyKind = iota
	xdhKeyX25519
	xdhKeyX448
)

// parsedServerboundLogin264 carries the fields the server needs from a packet
// that decoded cleanly. The other login packets are only checked for decode
// validity because their handlers always reject them in this state.
type parsedServerboundLogin264 struct {
	id            int
	username      playerName
	uuid          UUID
	clientKey     []byte
	clientKeyKind xdhKeyKind
	signature     FixedBytes32
}

// decodeServerboundLoginPacket264 decodes a serverbound login packet the way
// Minecraft 26.4's packet codecs do. The result distinguishes a field decode
// failure (DecoderException), trailing bytes (IOException wrapped in a
// DecoderException by the pipeline), and an id outside the login list.
func decodeServerboundLoginPacket264(pkt *mcPacket) (*parsedServerboundLogin264, loginPacketDecodeResult, int) {
	if _, ok := serverboundLoginPackets264[pkt.packetID]; !ok {
		return nil, loginPacketDecodeUnknownID, pkt.packetID
	}

	parsed := &parsedServerboundLogin264{id: pkt.packetID}
	r := bytes.NewReader(pkt.data)

	switch pkt.packetID {
	case 0x00: // hello: stringUtf8(16) + UUID
		if err := parsed.username.readFrom(r); err != nil {
			return nil, loginPacketDecodeFieldError, 0
		}
		if err := parsed.uuid.readFrom(r); err != nil {
			return nil, loginPacketDecodeFieldError, 0
		}

	case 0x01: // key: X509_XDH_PUBLIC_KEY (byteArray(384)) + fixed 32-byte tag
		var length Varint
		if err := length.readFrom(r); err != nil {
			return nil, loginPacketDecodeFieldError, 0
		}
		if length < 0 || int(length) > maxX25519PublicKeyLength {
			return nil, loginPacketDecodeFieldError, 0
		}
		keyBytes := make([]byte, int(length))
		if _, err := io.ReadFull(r, keyBytes); err != nil {
			return nil, loginPacketDecodeFieldError, 0
		}
		if err := parsed.signature.readFrom(r); err != nil {
			return nil, loginPacketDecodeFieldError, 0
		}
		kind, err := classifyXDHPublicKey(keyBytes)
		if err != nil {
			return nil, loginPacketDecodeFieldError, 0
		}
		parsed.clientKey = keyBytes
		parsed.clientKeyKind = kind

	case 0x02: // custom_query_answer: VarInt transaction id, rest is the payload
		var transactionID Varint
		if err := transactionID.readFrom(r); err != nil {
			return nil, loginPacketDecodeFieldError, 0
		}
		// ServerboundCustomQueryAnswerPacket.readUnknownPayload consumes every
		// remaining byte, so there can never be trailing data for this packet.
		_, _ = io.Copy(io.Discard, r)

	case 0x03, 0x05: // login_acknowledged and options_applied: unit codecs

	case 0x04: // cookie_response: Identifier + nullable byteArray(5120)
		key, err := readVanillaString(r, maxVanillaIdentifierChars)
		if err != nil || !validVanillaIdentifier(key) {
			return nil, loginPacketDecodeFieldError, 0
		}
		present, err := readByte(r)
		if err != nil {
			return nil, loginPacketDecodeFieldError, 0
		}
		if present != 0 {
			var length Varint
			if err := length.readFrom(r); err != nil {
				return nil, loginPacketDecodeFieldError, 0
			}
			if length < 0 || int(length) > maxVanillaCookieLength {
				return nil, loginPacketDecodeFieldError, 0
			}
			if _, err := io.CopyN(io.Discard, r, int64(length)); err != nil {
				return nil, loginPacketDecodeFieldError, 0
			}
		}
	}

	if extra := r.Len(); extra > 0 {
		return parsed, loginPacketDecodeExtraBytes, extra
	}
	return parsed, loginPacketDecodeOK, 0
}

// classifyXDHPublicKey mirrors what ByteBufCodecs.X509_XDH_PUBLIC_KEY plus the
// KeyFactory("XDH") accept at decode time: an X.509 SubjectPublicKeyInfo for
// X25519 or X448. X448 decodes but is later rejected by SessionKeyExchange
// (which only implements X25519), which surfaces as "Protocol error", not as a
// decoder error.
func classifyXDHPublicKey(der []byte) (xdhKeyKind, error) {
	if len(der) == 0 || len(der) > maxX25519PublicKeyLength {
		return xdhKeyInvalid, fmt.Errorf("bad XDH public key length: %d", len(der))
	}

	var spki struct {
		Algorithm struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		PublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &spki)
	if err != nil || len(rest) != 0 {
		return xdhKeyInvalid, fmt.Errorf("malformed XDH public key")
	}

	switch {
	case spki.Algorithm.Algorithm.Equal(oidX25519):
		if _, err := parseX25519PublicKey(der); err != nil {
			return xdhKeyInvalid, err
		}
		return xdhKeyX25519, nil

	case spki.Algorithm.Algorithm.Equal(oidX448):
		if spki.PublicKey.BitLength != 448 || len(spki.PublicKey.Bytes) != 56 {
			return xdhKeyInvalid, fmt.Errorf("malformed X448 public key")
		}
		return xdhKeyX448, nil
	}
	return xdhKeyInvalid, fmt.Errorf("public key is not XDH")
}

var (
	oidX25519 = asn1.ObjectIdentifier{1, 3, 101, 110}
	oidX448   = asn1.ObjectIdentifier{1, 3, 101, 111}
)

const (
	maxVanillaIdentifierChars = 32767
	maxVanillaCookieLength    = 5120
)

// maxVanillaUTF8BytesPerChar is Utf8String's utf8MaxBytes factor: three UTF-8
// bytes per UTF-16 code unit.
const maxVanillaUTF8BytesPerChar = 3

// readVanillaString applies Utf8String.read's limits: a VarInt length at most
// 3*maxChars bytes and a decoded Java String (UTF-16 code units) at most
// maxChars long.
func readVanillaString(r io.Reader, maxChars int) (string, error) {
	var length Varint
	if err := length.readFrom(r); err != nil {
		return "", err
	}
	if length < 0 || int(length) > maxChars*maxVanillaUTF8BytesPerChar {
		return "", fmt.Errorf("string length %d exceeds %d bytes", length, maxChars*maxVanillaUTF8BytesPerChar)
	}
	buf := make([]byte, int(length))
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	value := string(buf)
	if len(utf16.Encode([]rune(value))) > maxChars {
		return "", fmt.Errorf("string length exceeds %d characters", maxChars)
	}
	return value, nil
}

// validVanillaIdentifier mirrors Identifier.parse, which throws on invalid
// characters and is therefore a decode failure when readIdentifier is used.
func validVanillaIdentifier(value string) bool {
	namespace := "minecraft"
	path := value
	if separator := strings.IndexByte(value, ':'); separator >= 0 {
		path = value[separator+1:]
		if separator != 0 {
			namespace = value[:separator]
		}
	}
	if namespace == ".." {
		return false
	}
	for i := 0; i < len(namespace); i++ {
		switch c := namespace[i]; {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_', c == '-', c == '.':
		default:
			return false
		}
	}
	for i := 0; i < len(path); i++ {
		switch c := path[i]; {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_', c == '-', c == '.', c == '/':
		default:
			return false
		}
	}
	return true
}

type loginState264 int

const (
	loginStateKey264 loginState264 = iota
	loginStateApplyingEncryption264
	loginStateProtocolSwitching264
)

// loginPacketFailureReason builds the Login Disconnect reason for a packet the
// decoder rejected or the handler rejected by state. It returns ("", false)
// when the outbound login encoder has already been removed (after Login
// Finished), where vanilla closes the channel without a packet.
func loginPacketFailureReason(state loginState264, packetID int, result loginPacketDecodeResult, extraOrID int) (string, bool) {
	// After Login Finished the outbound login encoder has been removed. Any
	// failure while reading Login Acknowledged closes the channel without a
	// packet, because Minecraft cannot encode a Login Disconnect any more.
	if state == loginStateProtocolSwitching264 {
		return "", false
	}

	switch result {
	case loginPacketDecodeUnknownID:
		return genericReason(fmt.Sprintf("Internal Exception: io.netty.handler.codec.DecoderException: Received unknown packet id %d", extraOrID)), true
	case loginPacketDecodeFieldError:
		meta, _ := serverboundLoginPackets264[packetID]
		return genericReason(fmt.Sprintf("Internal Exception: io.netty.handler.codec.DecoderException: Failed to decode packet 'serverbound/minecraft:%s'", meta.name)), true
	case loginPacketDecodeExtraBytes:
		meta, _ := serverboundLoginPackets264[packetID]
		return genericReason(loginExtraBytesException(meta, extraOrID)), true
	}

	// The codec accepted the packet; the handler rejected it by state. The
	// login listener's Validate.validState messages are fixed Java strings.
	switch packetID {
	case 0x00:
		return genericReason(exceptionUnexpectedHello), true
	case 0x01:
		return genericReason(exceptionUnexpectedKey), true
	case 0x02, 0x04:
		return disconnectUnexpectedQueryResponse, true
	case 0x03:
		return genericReason(exceptionUnexpectedLoginAcknowledged), true
	case 0x05:
		return genericReason(exceptionUnexpectedOptionsApplied), true
	}
	return "", false
}

// loginExtraBytesException is the IOException PacketDecoder throws when a
// packet decoded successfully but the frame still had bytes left. The pipeline
// wraps it in a DecoderException, which is what the client sees.
func loginExtraBytesException(meta loginPacketMeta264, extra int) string {
	return fmt.Sprintf(
		"Internal Exception: io.netty.handler.codec.DecoderException: java.io.IOException: Packet login/serverbound/minecraft:%s (%s) was larger than I expected, found %d bytes extra whilst reading packet serverbound/minecraft:%s",
		meta.name, meta.className, extra, meta.name)
}
