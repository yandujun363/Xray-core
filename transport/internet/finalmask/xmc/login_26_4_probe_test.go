package xmc

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// newLogin264Fixture starts a 26.4 server-side login and performs Handshake and
// Login Start, leaving the server waiting for the key response. The client has
// already read the server's key request and parsed its fields.
type login264Fixture struct {
	client   net.Conn
	server   *serverConn
	protocol protocolVersion
	profile  loginProfile
	password string
	errCh    chan error

	salt       int64
	serverID   string
	serverKey  []byte
	shouldAuth Boolean
}

func newLogin264Fixture(t *testing.T, protocol protocolVersion, password, allowed string) *login264Fixture {
	t.Helper()
	profile := testLoginProfile()
	clientSide, serverSide := net.Pipe()
	server, err := wrapConnServer(
		context.Background(),
		serverSide,
		protocol,
		[]loginProfile{profile},
		password,
		nil,
		nil,
		nil,
		nil,
		nil,
		allowed,
		DefaultDataChannel,
		DefaultPaddingChannel,
	)
	if err != nil {
		t.Fatalf("wrap server conn: %v", err)
	}
	server.handshakeWindow = 5 * time.Second

	f := &login264Fixture{
		client:   clientSide,
		server:   server,
		protocol: protocol,
		profile:  profile,
		password: password,
		errCh:    make(chan error, 1),
	}
	t.Cleanup(func() {
		_ = clientSide.Close()
		_ = serverSide.Close()
		_ = server.Close()
	})
	go func() {
		err := server.handshake()
		if err != nil {
			_ = serverSide.Close() // unblock the client after the final reply
		}
		f.errCh <- err
	}()

	protocolNumber := protocol.number
	serverAddress := String("mc.example")
	serverPort := UnsignedShort(25565)
	nextState := Varint(2)
	if err := writePacket(clientSide, handshakeServerboundIntention, &protocolNumber, &serverAddress, &serverPort, &nextState); err != nil {
		t.Fatalf("write handshake: %v", err)
	}
	username := String(profile.Username)
	if err := writePacket(clientSide, protocol.login.serverboundLoginStart, &username, &profile.UUID); err != nil {
		t.Fatalf("write login start: %v", err)
	}

	pkt, err := readPacket(clientSide)
	if err != nil {
		t.Fatalf("read key request: %v", err)
	}
	if pkt.packetID != protocol.login.clientboundHello {
		t.Fatalf("key request id = 0x%02x", pkt.packetID)
	}
	var (
		salt      Long
		serverID  String
		serverKey Bytes
		auth      Boolean
	)
	if err := pkt.readFields(&salt, &serverID, &serverKey, &auth); err != nil {
		t.Fatalf("read key request fields: %v", err)
	}
	f.salt = int64(salt)
	f.serverID = string(serverID)
	f.serverKey = append([]byte(nil), serverKey...)
	f.shouldAuth = auth
	if f.serverID != "server" || !bool(f.shouldAuth) {
		t.Fatalf("key request serverId/auth = %q/%v", f.serverID, f.shouldAuth)
	}
	return f
}

// sendPasswordKeyResponse answers the key request with a password-derived
// X25519 key and the matching integrity tag, and returns the session keys and
// tag the client side derived.
func (f *login264Fixture) sendPasswordKeyResponse(t *testing.T) (*sessionKeys, []byte) {
	t.Helper()
	derived, err := derivePasswordLoginKeys(f.password, f.salt, int(f.protocol.number))
	if err != nil {
		t.Fatalf("derive password keys: %v", err)
	}
	serverPublicKey, err := parseX25519PublicKey(f.serverKey)
	if err != nil {
		t.Fatalf("parse server key: %v", err)
	}
	shared, err := derived.clientPrivate.ECDH(serverPublicKey)
	if err != nil {
		t.Fatalf("derive shared secret: %v", err)
	}
	keys, err := deriveSessionKeys(shared, f.salt, int(f.protocol.number), f.serverID, f.profile.Username)
	if err != nil {
		t.Fatalf("derive session keys: %v", err)
	}
	transcript := loginTranscript(int(f.protocol.number), f.salt, true, f.serverID, f.serverKey, f.profile.Username, derived.clientPublicDER)
	signature := integrityDigest(keys.integritySignature, transcript)

	clientKeyField := Bytes(derived.clientPublicDER)
	var sig FixedBytes32
	copy(sig[:], signature)
	if err := writePacket(f.client, f.protocol.login.serverboundKey, &clientKeyField, &sig); err != nil {
		t.Fatalf("write key response: %v", err)
	}
	return keys, signature
}

func (f *login264Fixture) expectDisconnectReason(t *testing.T, want string) {
	t.Helper()
	if err := f.client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	pkt, err := readPacket(f.client)
	if err != nil {
		t.Fatalf("read login disconnect: %v", err)
	}
	if pkt.packetID != f.protocol.login.clientboundLoginDisconnect {
		t.Fatalf("disconnect id = 0x%02x, want 0x%02x", pkt.packetID, f.protocol.login.clientboundLoginDisconnect)
	}
	var reason String
	if err := pkt.readFields(&reason); err != nil {
		t.Fatalf("read disconnect reason: %v", err)
	}
	if got := string(reason); got != want {
		t.Fatalf("disconnect reason = %q, want %q", got, want)
	}
}

func (f *login264Fixture) expectServerError(t *testing.T, contains string) {
	t.Helper()
	select {
	case err := <-f.errCh:
		if err == nil || !strings.Contains(err.Error(), contains) {
			t.Fatalf("server error = %v, want substring %q", err, contains)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not finish the handshake")
	}
}

func testWritePacketBytes(t *testing.T, w io.Writer, packetID int, data []byte) {
	t.Helper()
	raw := RestBytes(data)
	if err := writePacket(w, packetID, &raw); err != nil {
		t.Fatalf("write packet 0x%02x: %v", packetID, err)
	}
}

func TestDecodeServerboundLoginPacket264(t *testing.T) {
	profile := testLoginProfile()
	validHello := append(mcTestString("TestUser"), profile.UUID[:]...)
	keyDER, err := marshalX25519PublicKey(mustX25519Key(t).PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	makeKey := func(der []byte, extra ...byte) []byte {
		var body bytes.Buffer
		length := Varint(len(der))
		if err := length.writeTo(&body); err != nil {
			t.Fatal(err)
		}
		body.Write(der)
		body.Write(make([]byte, 32))
		body.Write(extra)
		return body.Bytes()
	}
	cookie := append(mcTestString("minecraft:foo"), 0)

	for name, tc := range map[string]struct {
		packetID   int
		data       []byte
		wantResult loginPacketDecodeResult
		wantExtra  int
		wantKind   xdhKeyKind
	}{
		"hello":            {0x00, validHello, loginPacketDecodeOK, 0, xdhKeyInvalid},
		"hello_truncated":  {0x00, validHello[:len(validHello)-1], loginPacketDecodeFieldError, 0, xdhKeyInvalid},
		"hello_trailing":   {0x00, append(append([]byte(nil), validHello...), 0), loginPacketDecodeExtraBytes, 1, xdhKeyInvalid},
		"key":              {0x01, makeKey(keyDER), loginPacketDecodeOK, 0, xdhKeyX25519},
		"key_truncated":    {0x01, makeKey(keyDER)[:len(makeKey(keyDER))-1], loginPacketDecodeFieldError, 0, xdhKeyInvalid},
		"key_trailing":     {0x01, makeKey(keyDER, 0), loginPacketDecodeExtraBytes, 1, xdhKeyInvalid},
		"key_too_long":     {0x01, append(Varint(385).bytesForTest(t), make([]byte, 385+32)...), loginPacketDecodeFieldError, 0, xdhKeyInvalid},
		"key_malformed":    {0x01, makeKey([]byte("hi")), loginPacketDecodeFieldError, 0, xdhKeyInvalid},
		"key_x448":         {0x01, makeKey(append([]byte{0x30, 0x42, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6f, 0x03, 0x39, 0x00}, make([]byte, 56)...)), loginPacketDecodeOK, 0, xdhKeyX448},
		"custom_query":     {0x02, []byte{0x07, 0x00}, loginPacketDecodeOK, 0, xdhKeyInvalid},
		"custom_query_bad": {0x02, nil, loginPacketDecodeFieldError, 0, xdhKeyInvalid},
		"login_ack":        {0x03, nil, loginPacketDecodeOK, 0, xdhKeyInvalid},
		"login_ack_extra":  {0x03, []byte{0}, loginPacketDecodeExtraBytes, 1, xdhKeyInvalid},
		"cookie":           {0x04, cookie, loginPacketDecodeOK, 0, xdhKeyInvalid},
		"cookie_bad_id":    {0x04, append(mcTestString("BAD ID"), 0), loginPacketDecodeFieldError, 0, xdhKeyInvalid},
		"cookie_trailing":  {0x04, append(cookie, 0), loginPacketDecodeExtraBytes, 1, xdhKeyInvalid},
		"options":          {0x05, nil, loginPacketDecodeOK, 0, xdhKeyInvalid},
		"options_extra":    {0x05, []byte{0}, loginPacketDecodeExtraBytes, 1, xdhKeyInvalid},
		"unknown":          {0x09, nil, loginPacketDecodeUnknownID, 0x09, xdhKeyInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			parsed, result, extraOrID := decodeServerboundLoginPacket264(&mcPacket{packetID: tc.packetID, data: tc.data})
			if result != tc.wantResult || extraOrID != tc.wantExtra {
				t.Fatalf("result = %d/%d, want %d/%d", result, extraOrID, tc.wantResult, tc.wantExtra)
			}
			if result == loginPacketDecodeOK && tc.packetID == 0x01 && parsed.clientKeyKind != tc.wantKind {
				t.Fatalf("key kind = %d, want %d", parsed.clientKeyKind, tc.wantKind)
			}
		})
	}
}

func TestLoginPacketFailureReasons26_4(t *testing.T) {
	decoderKey := genericReason("Internal Exception: io.netty.handler.codec.DecoderException: Failed to decode packet 'serverbound/minecraft:key'")
	extraKey := genericReason("Internal Exception: io.netty.handler.codec.DecoderException: java.io.IOException: Packet login/serverbound/minecraft:key (ServerboundKeyPacket) was larger than I expected, found 3 bytes extra whilst reading packet serverbound/minecraft:key")
	cases := []struct {
		state    loginState264
		packetID int
		result   loginPacketDecodeResult
		extra    int
		want     string
		send     bool
	}{
		{loginStateKey264, 0x01, loginPacketDecodeFieldError, 0, decoderKey, true},
		{loginStateKey264, 0x01, loginPacketDecodeExtraBytes, 3, extraKey, true},
		{loginStateKey264, 0x09, loginPacketDecodeUnknownID, 9, genericReason("Internal Exception: io.netty.handler.codec.DecoderException: Received unknown packet id 9"), true},
		{loginStateKey264, 0x00, loginPacketDecodeOK, 0, genericReason(exceptionUnexpectedHello), true},
		{loginStateKey264, 0x02, loginPacketDecodeOK, 0, disconnectUnexpectedQueryResponse, true},
		{loginStateKey264, 0x04, loginPacketDecodeOK, 0, disconnectUnexpectedQueryResponse, true},
		{loginStateKey264, 0x03, loginPacketDecodeOK, 0, genericReason(exceptionUnexpectedLoginAcknowledged), true},
		{loginStateKey264, 0x05, loginPacketDecodeOK, 0, genericReason(exceptionUnexpectedOptionsApplied), true},
		{loginStateApplyingEncryption264, 0x01, loginPacketDecodeOK, 0, genericReason(exceptionUnexpectedKey), true},
		{loginStateApplyingEncryption264, 0x00, loginPacketDecodeOK, 0, genericReason(exceptionUnexpectedHello), true},
		// After Login Finished the outbound login encoder is gone: no reason, no packet.
		{loginStateProtocolSwitching264, 0x00, loginPacketDecodeOK, 0, "", false},
		{loginStateProtocolSwitching264, 0x01, loginPacketDecodeFieldError, 0, "", false},
	}
	for _, tc := range cases {
		got, send := loginPacketFailureReason(tc.state, tc.packetID, tc.result, tc.extra)
		if send != tc.send || got != tc.want {
			t.Errorf("state %d packet 0x%02x result %d: got (%q, %v), want (%q, %v)", tc.state, tc.packetID, tc.result, got, send, tc.want, tc.send)
		}
	}
}

func TestServerLogin264KeyPacketFailures(t *testing.T) {
	protocol, _ := protocolVersionByNumber(779)
	der, err := marshalX25519PublicKey(mustX25519Key(t).PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	keyBody := func(key []byte) []byte {
		var body bytes.Buffer
		length := Varint(len(key))
		_ = length.writeTo(&body)
		body.Write(key)
		body.Write(make([]byte, 32))
		return body.Bytes()
	}
	decoderReason := genericReason("Internal Exception: io.netty.handler.codec.DecoderException: Failed to decode packet 'serverbound/minecraft:key'")
	cases := map[string]struct {
		data []byte
		want string
	}{
		"malformed_der":  {keyBody([]byte("hi")), decoderReason},
		"truncated_log":  {keyBody(appended(der, 0))[:30], decoderReason},
		"too_long_385":   {keyBody(bytes.Repeat([]byte{0}, 385)), decoderReason},
		"too_long_1024":  {keyBody(bytes.Repeat([]byte{0}, 1024)), decoderReason},
		"trailing_byte":  {append(keyBody(der), 0), genericReason("Internal Exception: io.netty.handler.codec.DecoderException: java.io.IOException: Packet login/serverbound/minecraft:key (ServerboundKeyPacket) was larger than I expected, found 1 bytes extra whilst reading packet serverbound/minecraft:key")},
		"x448_valid_key": {keyBody(append([]byte{0x30, 0x42, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6f, 0x03, 0x39, 0x00}, make([]byte, 56)...)), genericReason(exceptionProtocolError)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newLogin264Fixture(t, protocol, "correct-horse-battery-staple", "")
			testWritePacketBytes(t, f.client, protocol.login.serverboundKey, tc.data)
			f.expectDisconnectReason(t, tc.want)
			f.expectServerError(t, "login rejected")
		})
	}
}

func TestServerLogin264UnexpectedPacketsByState(t *testing.T) {
	protocol, _ := protocolVersionByNumber(779)
	profile := testLoginProfile()
	validHello := append(mcTestString(profile.Username), profile.UUID[:]...)
	validKeyDER, err := marshalX25519PublicKey(mustX25519Key(t).PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	var keyBody bytes.Buffer
	keyLength := Varint(len(validKeyDER))
	_ = keyLength.writeTo(&keyBody)
	keyBody.Write(validKeyDER)
	keyBody.Write(make([]byte, 32))
	validCookie := append(mcTestString("minecraft:foo"), 0)

	type injection struct {
		packetID int
		data     []byte
		want     string
	}
	keyState := []injection{
		{0x00, validHello, genericReason(exceptionUnexpectedHello)},
		{0x02, []byte{0x01, 0x00}, disconnectUnexpectedQueryResponse},
		{0x04, validCookie, disconnectUnexpectedQueryResponse},
		{0x03, nil, genericReason(exceptionUnexpectedLoginAcknowledged)},
		{0x05, nil, genericReason(exceptionUnexpectedOptionsApplied)},
		{0x09, nil, genericReason("Internal Exception: io.netty.handler.codec.DecoderException: Received unknown packet id 9")},
		{0x00, nil, genericReason(exceptionNameTooLong)},
		{0x03, []byte{0}, genericReason("Internal Exception: io.netty.handler.codec.DecoderException: java.io.IOException: Packet login/serverbound/minecraft:login_acknowledged (ServerboundLoginAcknowledgedPacket) was larger than I expected, found 1 bytes extra whilst reading packet serverbound/minecraft:login_acknowledged")},
	}
	for i, tc := range keyState {
		t.Run("key_state_"+itoaTest(i), func(t *testing.T) {
			f := newLogin264Fixture(t, protocol, "correct-horse-battery-staple", "")
			testWritePacketBytes(t, f.client, tc.packetID, tc.data)
			f.expectDisconnectReason(t, tc.want)
			f.expectServerError(t, "login rejected")
		})
	}

	applyingState := []injection{
		{0x00, validHello, genericReason(exceptionUnexpectedHello)},
		{0x01, keyBody.Bytes(), genericReason(exceptionUnexpectedKey)},
		{0x02, []byte{0x01, 0x00}, disconnectUnexpectedQueryResponse},
		{0x04, validCookie, disconnectUnexpectedQueryResponse},
		{0x03, nil, genericReason(exceptionUnexpectedLoginAcknowledged)},
		{0x05, []byte{0}, genericReason("Internal Exception: io.netty.handler.codec.DecoderException: java.io.IOException: Packet login/serverbound/minecraft:options_applied (ServerboundOptionsAppliedPacket) was larger than I expected, found 1 bytes extra whilst reading packet serverbound/minecraft:options_applied")},
		{0x09, nil, genericReason("Internal Exception: io.netty.handler.codec.DecoderException: Received unknown packet id 9")},
		{0x00, nil, genericReason(exceptionNameTooLong)},
	}
	for i, tc := range applyingState {
		t.Run("applying_state_"+itoaTest(i), func(t *testing.T) {
			f := newLogin264Fixture(t, protocol, "correct-horse-battery-staple", "")
			f.sendPasswordKeyResponse(t)
			pkt, err := readPacket(f.client)
			if err != nil || pkt.packetID != protocol.login.clientboundApplyOptions {
				t.Fatalf("read apply options: id=0x%02x err=%v", pkt.packetID, err)
			}
			testWritePacketBytes(t, f.client, tc.packetID, tc.data)
			f.expectDisconnectReason(t, tc.want)
			f.expectServerError(t, "login rejected")
		})
	}
}

// TestServerLogin264SilentCloseAfterFinished checks that anything other than
// the Login Acknowledged after Login Finished closes the connection without a
// packet: vanilla removed its outbound login encoder when Login Finished was
// sent, so it cannot encode a Login Disconnect there.
func TestServerLogin264SilentCloseAfterFinished(t *testing.T) {
	protocol, _ := protocolVersionByNumber(779)
	profile := testLoginProfile()
	validHello := append(mcTestString(profile.Username), profile.UUID[:]...)
	for name, tc := range map[string]struct {
		packetID int
		data     []byte
	}{
		"hello":   {0x00, validHello},
		"key":     {0x01, append(Varint(0).bytesForTest(t), make([]byte, 32)...)},
		"extra":   {0x03, []byte{0}},
		"unknown": {0x09, nil},
	} {
		t.Run(name, func(t *testing.T) {
			f := newLogin264Fixture(t, protocol, "correct-horse-battery-staple", "")
			keys, signature := f.sendPasswordKeyResponse(t)
			pkt, err := readPacket(f.client)
			if err != nil || pkt.packetID != protocol.login.clientboundApplyOptions {
				t.Fatalf("read apply options: id=0x%02x err=%v", pkt.packetID, err)
			}
			if err := writePacket(f.client, protocol.login.serverboundOptionsApplied); err != nil {
				t.Fatalf("write options applied: %v", err)
			}
			ivS2C, ivC2S := javaIVPair(signature)
			reader, err := newCryptoReaderWithKey(f.client, keys.streamAToB, ivS2C)
			if err != nil {
				t.Fatal(err)
			}
			writer, err := newCryptoWriterWithKey(f.client, keys.streamBToA, ivC2S)
			if err != nil {
				t.Fatal(err)
			}
			finished, err := readPacket(reader)
			if err != nil || finished.packetID != protocol.login.clientboundLoginFinished {
				t.Fatalf("read login finished: id=0x%02x err=%v", finished.packetID, err)
			}
			testWritePacketBytes(t, writer, tc.packetID, tc.data)

			if err := f.client.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil &&
				!errors.Is(err, io.ErrClosedPipe) && !errors.Is(err, net.ErrClosed) {
				t.Fatal(err)
			}
			if pkt, err := readPacket(reader); err == nil {
				t.Fatalf("server sent packet 0x%02x after Login Finished, want silent close", pkt.packetID)
			} else if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrClosedPipe) && !isTimeoutError(err) {
				t.Fatalf("read error = %v, want EOF/timeout", err)
			}
			f.expectServerError(t, "unexpected login packet")
		})
	}
}

func TestAllowedConnectionIDsLegacyPing(t *testing.T) {
	protocol, _ := protocolVersionByNumber(779)
	profile := testLoginProfile()
	password := "correct-horse-battery-staple"

	run := func(allowed string, payload []byte) []byte {
		t.Helper()
		clientSide, serverSide := net.Pipe()
		server, err := wrapConnServer(context.Background(), serverSide, protocol, []loginProfile{profile}, password, nil, nil, nil, nil, nil, allowed, DefaultDataChannel, DefaultPaddingChannel)
		if err != nil {
			t.Fatalf("wrap server conn: %v", err)
		}
		server.handshakeWindow = 5 * time.Second
		done := make(chan struct{})
		go func() {
			_ = server.handshake()
			_ = serverSide.Close()
			close(done)
		}()
		if _, err := clientSide.Write(payload); err != nil {
			t.Fatalf("write legacy ping: %v", err)
		}
		if err := clientSide.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		response := make([]byte, 0, 512)
		buf := make([]byte, 512)
		for {
			n, err := clientSide.Read(buf)
			if n > 0 {
				response = append(response, buf[:n]...)
			}
			if err != nil {
				break
			}
		}
		_ = clientSide.Close()
		_ = server.Close()
		<-done
		return response
	}

	ping16 := func(host string) []byte {
		t.Helper()
		payload := append([]byte{127}, legacyTestString(host)...)
		var port [4]byte
		binary.BigEndian.PutUint32(port[:], 25565)
		payload = append(payload, port[:]...)
		var out bytes.Buffer
		out.Write([]byte{0xFE, 0x01, 0xFA})
		out.Write(legacyTestString("MC|PingHost"))
		var size [2]byte
		binary.BigEndian.PutUint16(size[:], uint16(len(payload)))
		out.Write(size[:])
		out.Write(payload)
		return out.Bytes()
	}

	for name, tc := range map[string]struct {
		allowed string
		ping    []byte
		reply   bool
	}{
		"disabled_fe":        {"", []byte{0xFE}, true},
		"disabled_fe01":      {"", []byte{0xFE, 0x01}, true},
		"disabled_ping16":    {"", ping16("localhost"), true},
		"allowed_fe":         {"allowed-a", []byte{0xFE}, false},
		"allowed_fe01":       {"allowed-a", []byte{0xFE, 0x01}, false},
		"allowed_ping16":     {"allowed-a", ping16("localhost"), false},
		"allowed_ping16_id":  {"allowed-a", ping16("localhost?_id=allowed-a"), true},
		"allowed_ping16_bad": {"allowed-a", ping16("localhost?_id=bad"), false},
	} {
		t.Run(name, func(t *testing.T) {
			response := run(tc.allowed, tc.ping)
			if tc.reply && (len(response) == 0 || response[0] != 0xFF) {
				t.Fatalf("legacy ping was not answered: %x", response)
			}
			if !tc.reply && len(response) != 0 {
				t.Fatalf("legacy ping was answered with %x", response)
			}
		})
	}
}

func TestNonCanonicalVarintsAccepted(t *testing.T) {
	// Minecraft's VarInt.read accepts a padded encoding of a small value.
	value, length, err := readVarintWithLength(bytes.NewReader([]byte{0x8B, 0x86, 0x00}))
	if err != nil || value != 779 || length != 3 {
		t.Fatalf("non-canonical varint = (%d, %d, %v), want (779, 3, nil)", value, length, err)
	}
	// The outer frame prefix is limited to three bytes like Varint21FrameDecoder.
	value, length, err = readFrameLengthWithLength(bytes.NewReader([]byte{0x94, 0x00}))
	if err != nil || value != 20 || length != 2 {
		t.Fatalf("non-canonical frame length = (%d, %d, %v), want (20, 2, nil)", value, length, err)
	}
	if _, _, err := readFrameLengthWithLength(bytes.NewReader([]byte{0x80, 0x80, 0x80, 0x00})); err == nil {
		t.Fatal("four-byte frame prefix was accepted")
	}

	// The two CorruptedFrameException texts vanilla's login listener forwards.
	if _, _, err := readFrame(bytes.NewReader([]byte{0}), 100); !errors.Is(err, errFrameLengthZero) {
		t.Fatalf("zero-length frame error = %v", err)
	}
	if _, _, err := readFrame(bytes.NewReader([]byte{0x80, 0x80, 0x80, 0x00}), 100); !errors.Is(err, errFrameLengthWide) {
		t.Fatalf("wide frame prefix error = %v", err)
	}
}

func mcTestString(value string) []byte {
	var out bytes.Buffer
	length := Varint(len(value))
	_ = length.writeTo(&out)
	out.WriteString(value)
	return out.Bytes()
}

func legacyTestString(value string) []byte {
	var out bytes.Buffer
	units := utf16.Encode([]rune(value))
	var size [2]byte
	binary.BigEndian.PutUint16(size[:], uint16(len(units)))
	out.Write(size[:])
	for _, unit := range units {
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], unit)
		out.Write(b[:])
	}
	return out.Bytes()
}

func appended(value []byte, extra ...byte) []byte {
	return append(append([]byte(nil), value...), extra...)
}

func itoaTest(i int) string {
	return string(rune('a' + i))
}

func (v Varint) bytesForTest(t *testing.T) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := v.writeTo(&out); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func mustX25519Key(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	key, err := newX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	return key
}
