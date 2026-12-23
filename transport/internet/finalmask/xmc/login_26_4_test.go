package xmc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func testLoginProfile() loginProfile {
	var id UUID
	for i := range id {
		id[i] = byte(i + 1)
	}
	return loginProfile{
		Username: "TestUser",
		UUID:     id,
		Properties: loginProperties{{
			Name:      "textures",
			Value:     "textures-value",
			Signature: "textures-signature",
			Signed:    true,
		}},
	}
}

func testRSAKeys(t *testing.T, password string) (*rsa.PrivateKey, []byte, []byte) {
	t.Helper()
	key, err := DeriveRSAKey(password)
	if err != nil {
		t.Fatalf("derive RSA key: %v", err)
	}
	privateDER := x509.MarshalPKCS1PrivateKey(key)
	publicDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("marshal RSA public key: %v", err)
	}
	return key, privateDER, publicDER
}

type recordingConn struct {
	net.Conn

	mu      sync.Mutex
	written []byte
}

func (c *recordingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.mu.Lock()
	c.written = append(c.written, p[:n]...)
	c.mu.Unlock()
	return n, err
}

func (c *recordingConn) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.written)
}

func runTestLogin(t *testing.T, protocol protocolVersion, serverPassword, clientPassword string) (clientErr, serverErr error, recorded []byte) {
	t.Helper()
	return runTestLoginWithHost(t, protocol, serverPassword, clientPassword, "mc.example")
}

func runTestLoginWithHost(t *testing.T, protocol protocolVersion, serverPassword, clientPassword, hostname string) (clientErr, serverErr error, recorded []byte) {
	t.Helper()
	return runTestLoginWithOptions(t, protocol, serverPassword, clientPassword, hostname, "")
}

func runTestLoginWithOptions(t *testing.T, protocol protocolVersion, serverPassword, clientPassword, hostname, allowedConnectionIDs string) (clientErr, serverErr error, recorded []byte) {
	t.Helper()
	profile := testLoginProfile()
	var (
		privateDER []byte
		publicDER  []byte
	)
	if !protocol.loginX25519 {
		_, privateDER, publicDER = testRSAKeys(t, serverPassword)
	}

	clientSide, serverSide := net.Pipe()
	recorder := &recordingConn{Conn: clientSide}

	server, err := wrapConnServer(
		context.Background(),
		serverSide,
		protocol,
		[]loginProfile{profile},
		serverPassword,
		privateDER,
		publicDER,
		nil,
		nil,
		nil,
		allowedConnectionIDs,
		DefaultDataChannel,
		DefaultPaddingChannel,
	)
	if err != nil {
		t.Fatalf("wrap server conn: %v", err)
	}
	server.handshakeWindow = 5 * time.Second
	client, err := newClientConn(
		context.Background(),
		context.Background(),
		recorder,
		protocol,
		[]loginProfile{profile},
		clientPassword,
		publicDER,
		hostname,
		nil,
		nil,
		DefaultDataChannel,
		DefaultPaddingChannel,
	)
	if err != nil {
		t.Fatalf("new client conn: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		serverErr = server.handshake()
		if serverErr != nil {
			_ = serverSide.Close()
		}
	}()
	go func() {
		defer wg.Done()
		clientErr = client.handshake()
		if clientErr != nil {
			_ = clientSide.Close()
		}
	}()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("login handshake timed out")
	}

	recorded = recorder.bytes()
	// Closing the pipe first unblocks the tick goroutines before Close flushes
	// the last tick, which otherwise can wait for its write deadline.
	_ = clientSide.Close()
	_ = serverSide.Close()
	_ = client.Close()
	_ = server.Close()
	return clientErr, serverErr, recorded
}

func TestProtocolTable26_4(t *testing.T) {
	old, ok := protocolVersionByNumber(777)
	if !ok {
		t.Fatal("26.3 row is missing")
	}
	if old.loginX25519 {
		t.Fatal("26.3 must keep the old login")
	}
	if old.login.serverboundOptionsApplied != 0 || old.login.clientboundApplyOptions != 0 {
		t.Fatalf("26.3 options packet ids = %d/%d, want zero values",
			old.login.serverboundOptionsApplied, old.login.clientboundApplyOptions)
	}
	if old.handshakeHostMaxLength != 255 {
		t.Fatalf("26.3 handshake host limit = %d, want 255", old.handshakeHostMaxLength)
	}

	for _, number := range []Varint{778, 779} {
		version, ok := protocolVersionByNumber(number)
		if !ok {
			t.Fatalf("protocol %d row is missing", number)
		}
		if !version.loginX25519 {
			t.Fatalf("protocol %d must use the X25519 login", number)
		}
		if !version.loginFinishedSessionID {
			t.Fatalf("protocol %d must carry the session id", number)
		}
		if version.login.serverboundOptionsApplied != 0x05 ||
			version.login.clientboundApplyOptions != 0x06 ||
			version.login.serverboundLoginStart != 0x00 ||
			version.login.serverboundKey != 0x01 ||
			version.login.serverboundLoginAcknowledged != 0x03 ||
			version.login.clientboundHello != 0x01 ||
			version.login.clientboundLoginFinished != 0x02 ||
			version.login.clientboundLoginCompression != 0x03 {
			t.Fatalf("protocol %d login ids: %+v", number, version.login)
		}
		if version.configuration != configurationPacketIDs121 {
			t.Fatalf("protocol %d configuration ids changed: %+v", number, version.configuration)
		}
		if version.handshakeHostMaxLength != 1024 {
			t.Fatalf("protocol %d handshake host limit = %d, want 1024", number, version.handshakeHostMaxLength)
		}
	}

	if version, _ := protocolVersionByNumber(778); version.name != "26.4" {
		t.Fatalf("26.4 name = %q", version.name)
	}
	if version, _ := protocolVersionByNumber(779); version.name != "26.4.1" {
		t.Fatalf("26.4.1 name = %q", version.name)
	}
	if latestProtocolVersion.number != 779 {
		t.Fatalf("latest protocol = %d, want 779", latestProtocolVersion.number)
	}
}

func mustHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	return decoded
}

// The Minecraft vectors (session HKDF, transcript, IV and auth digest) were
// produced with JDK 27's XDH/HKDF/HMAC/KDF and Apache Commons Codec's Base32
// hex table, following the 26.4.1 client source (SessionKeyExchange,
// SessionKeys, StreamCryptoUtils, ServerLoginPacketListenerImpl). The
// password-mode key pair vectors pin this mask's cached-master PBKDF2+HKDF
// layout.
func TestX25519CryptoVectors(t *testing.T) {
	shared := make([]byte, 32)
	for i := range shared {
		shared[i] = byte(i)
	}
	const salt int64 = 0x0123456789abcdef
	const protocol = 779
	const serverName, clientName = "server", "TestUser"

	keys, err := deriveSessionKeys(shared, salt, protocol, serverName, clientName)
	if err != nil {
		t.Fatalf("derive session keys: %v", err)
	}
	for name, tc := range map[string]struct {
		got  []byte
		want string
	}{
		"a_to_b":    {keys.streamAToB, "75a04a89845b2bcf6afbfa89dc6643ef"},
		"b_to_a":    {keys.streamBToA, "4199fb13e8e91fabb014fd9f7ccf0de9"},
		"auth":      {keys.authSignature, "8f9923d40aee632b393121309e810138e751d1330aae871d7d66b716edaeb4fb"},
		"integrity": {keys.integritySignature, "ccd3882ba6664ea09e4f6532207c7bd3bd6f4d43dc2df62cb53ee5edb5c203aa"},
	} {
		if want := mustHex(t, tc.want); !bytes.Equal(tc.got, want) {
			t.Errorf("%s = %x, want %x", name, tc.got, want)
		}
	}

	serverPublicKey := make([]byte, 44)
	for i := range serverPublicKey {
		serverPublicKey[i] = byte(0x30 + i)
	}
	clientPublicKey := make([]byte, 44)
	for i := range clientPublicKey {
		clientPublicKey[i] = byte(0x60 + i)
	}
	transcript := loginTranscript(protocol, salt, true, serverName, serverPublicKey, clientName, clientPublicKey)
	wantTranscript := mustHex(t, "0000030b2b0123456789abcdef2b012b7365727665722b303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b2b54657374557365722b606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b")
	if !bytes.Equal(transcript, wantTranscript) {
		t.Errorf("transcript = %x, want %x", transcript, wantTranscript)
	}
	if got := integrityDigest(keys.integritySignature, transcript); !bytes.Equal(got, mustHex(t, "ba8d0b1c917c156fe53dd94e5fa654a2b575dd889e3f01acacc923b0d9f804e8")) {
		t.Errorf("integrity digest = %x", got)
	}

	signature := make([]byte, 32)
	for i := range signature {
		signature[i] = byte(0xf0 + i*7)
	}
	if got := javaByteArrayHashCode(signature); got != 229464945 {
		t.Errorf("Arrays.hashCode = %d, want 229464945", got)
	}
	serverIV, clientIV := javaIVPair(signature)
	if want := mustHex(t, "b4a06cb2076603c6aa1554c61f65e945"); !bytes.Equal(serverIV, want) {
		t.Errorf("server IV = %x, want %x", serverIV, want)
	}
	if want := mustHex(t, "67b743f6b2bfbfa56801fffa940d8574"); !bytes.Equal(clientIV, want) {
		t.Errorf("client IV = %x, want %x", clientIV, want)
	}

	if got := computeAuthDigest(keys.authSignature, serverPublicKey, clientPublicKey); got != "QFKTQKFV44M7480IKFLQGG8P6ES2M3AAT87EFM27" {
		t.Errorf("auth digest = %q", got)
	}

	derivedKeys, err := derivePasswordLoginKeys("correct-horse-battery-staple", salt, protocol)
	if err != nil {
		t.Fatalf("derive password login keys: %v", err)
	}
	if want := mustHex(t, "302a300506032b656e032100b29f73a561f21ee4cc3632126b32f8e85b3206f78e90c3d5feefb80312b21674"); !bytes.Equal(derivedKeys.serverPublicDER, want) {
		t.Errorf("server DER = %x, want %x", derivedKeys.serverPublicDER, want)
	}
	if want := mustHex(t, "302a300506032b656e032100e6923f6925c16894c9d77fb874fd3de327e44c871973c216541f02d760a6de06"); !bytes.Equal(derivedKeys.clientPublicDER, want) {
		t.Errorf("client DER = %x, want %x", derivedKeys.clientPublicDER, want)
	}
}

func TestPasswordMasterKeyCache(t *testing.T) {
	passwordMasterMu.Lock()
	passwordMasterCache = make(map[[32]byte][]byte)
	passwordMasterMu.Unlock()

	const password = "correct-horse-battery-staple"
	first, err := passwordMasterKey(password)
	if err != nil {
		t.Fatalf("password master key: %v", err)
	}
	for i := 0; i < 3; i++ {
		if _, err := derivePasswordLoginKeys(password, int64(i), 779); err != nil {
			t.Fatalf("derive password login keys %d: %v", i, err)
		}
	}
	second, err := passwordMasterKey(password)
	if err != nil {
		t.Fatalf("password master key again: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("cached master key changed")
	}
	passwordMasterMu.Lock()
	cached := len(passwordMasterCache)
	passwordMasterMu.Unlock()
	if cached != 1 {
		t.Fatalf("password master cache has %d entries, want 1 (PBKDF2 must run once per password)", cached)
	}

	// The connection salt and protocol are still bound into the per-connection
	// key pair derivation, so different connections never reuse a public key.
	derivedA, err := derivePasswordLoginKeys(password, 1, 779)
	if err != nil {
		t.Fatal(err)
	}
	derivedB, err := derivePasswordLoginKeys(password, 2, 779)
	if err != nil {
		t.Fatal(err)
	}
	derivedC, err := derivePasswordLoginKeys(password, 1, 778)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(derivedA.serverPublicDER, derivedB.serverPublicDER) ||
		bytes.Equal(derivedA.serverPublicDER, derivedC.serverPublicDER) ||
		bytes.Equal(derivedA.clientPublicDER, derivedB.clientPublicDER) ||
		bytes.Equal(derivedA.clientPublicDER, derivedC.clientPublicDER) {
		t.Fatal("per-connection key pairs do not depend on protocol/salt")
	}
}

func TestLoginTranscriptCoversEveryField(t *testing.T) {
	const salt int64 = 0x0123456789abcdef
	serverKey := []byte{1, 2, 3}
	clientKey := []byte{4, 5, 6}
	base := loginTranscript(779, salt, true, "server", serverKey, "TestUser", clientKey)

	variants := map[string][]byte{
		"protocol":           loginTranscript(778, salt, true, "server", serverKey, "TestUser", clientKey),
		"salt":               loginTranscript(779, salt+1, true, "server", serverKey, "TestUser", clientKey),
		"shouldAuthenticate": loginTranscript(779, salt, false, "server", serverKey, "TestUser", clientKey),
		"serverName":         loginTranscript(779, salt, true, "other", serverKey, "TestUser", clientKey),
		"serverKey":          loginTranscript(779, salt, true, "server", []byte{1, 2, 4}, "TestUser", clientKey),
		"clientName":         loginTranscript(779, salt, true, "server", serverKey, "OtherUser", clientKey),
		"clientKey":          loginTranscript(779, salt, true, "server", serverKey, "TestUser", []byte{4, 5, 7}),
	}
	for name, variant := range variants {
		if bytes.Equal(variant, base) {
			t.Errorf("%s did not change the transcript", name)
		}
	}
}

func TestPasswordLogin26_4(t *testing.T) {
	const password = "correct-horse-battery-staple"
	for _, number := range []Varint{778, 779} {
		protocol, _ := protocolVersionByNumber(number)
		t.Run(protocol.name, func(t *testing.T) {
			clientErr, serverErr, recorded := runTestLogin(t, protocol, password, password)
			if clientErr != nil {
				t.Fatalf("client login failed: %v", clientErr)
			}
			if serverErr != nil {
				t.Fatalf("server login failed: %v", serverErr)
			}
			if bytes.Contains(recorded, []byte(password)) {
				t.Fatal("password appears in bytes sent by the client")
			}
		})
	}
}

func TestPasswordLogin26_4WrongPassword(t *testing.T) {
	for _, number := range []Varint{778, 779} {
		protocol, _ := protocolVersionByNumber(number)
		t.Run(protocol.name, func(t *testing.T) {
			clientErr, serverErr, recorded := runTestLogin(t, protocol, "server-password", "client-password")
			if serverErr == nil {
				t.Fatal("server login unexpectedly succeeded")
			}
			if clientErr == nil || !strings.Contains(clientErr.Error(), "server public key mismatch") {
				t.Fatalf("client error = %v, want server public key mismatch", clientErr)
			}
			if bytes.Contains(recorded, []byte("server-password")) || bytes.Contains(recorded, []byte("client-password")) {
				t.Fatal("a password appears in bytes sent by the client")
			}
		})
	}
}

func TestServerRejectsWrongClientKeyWithVanillaReason(t *testing.T) {
	const password = "correct-horse-battery-staple"
	profile := testLoginProfile()
	for _, number := range []Varint{778, 779} {
		protocol, _ := protocolVersionByNumber(number)
		t.Run(protocol.name, func(t *testing.T) {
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
				"",
				DefaultDataChannel,
				DefaultPaddingChannel,
			)
			if err != nil {
				t.Fatalf("wrap server conn: %v", err)
			}
			server.handshakeWindow = 5 * time.Second
			serverErr := make(chan error, 1)
			go func() {
				serverErr <- server.handshake()
			}()
			defer func() {
				_ = clientSide.Close()
				_ = serverSide.Close()
				_ = server.Close()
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
				salt               Long
				serverID           String
				serverKey          Bytes
				shouldAuthenticate Boolean
			)
			if err := pkt.readFields(&salt, &serverID, &serverKey, &shouldAuthenticate); err != nil {
				t.Fatalf("read key request fields: %v", err)
			}
			serverPublicKey, err := parseX25519PublicKey(serverKey)
			if err != nil {
				t.Fatalf("parse server key: %v", err)
			}
			// This probe uses a random X25519 key and a valid vanilla
			// signature, but it does not have the password-derived client key.
			clientPrivateKey, err := newX25519Key()
			if err != nil {
				t.Fatal(err)
			}
			clientPublicKeyDER, err := marshalX25519PublicKey(clientPrivateKey.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			sharedSecret, err := clientPrivateKey.ECDH(serverPublicKey)
			if err != nil {
				t.Fatalf("derive shared secret: %v", err)
			}
			keys, err := deriveSessionKeys(sharedSecret, int64(salt), int(protocol.number), string(serverID), profile.Username)
			if err != nil {
				t.Fatal(err)
			}
			transcript := loginTranscript(int(protocol.number), int64(salt), bool(shouldAuthenticate), string(serverID), serverKey, profile.Username, clientPublicKeyDER)
			signatureBytes := FixedBytes32{}
			copy(signatureBytes[:], integrityDigest(keys.integritySignature, transcript))
			clientKeyField := Bytes(clientPublicKeyDER)
			if err := writePacket(clientSide, protocol.login.serverboundKey, &clientKeyField, &signatureBytes); err != nil {
				t.Fatalf("write key response: %v", err)
			}

			pkt, err = readPacket(clientSide)
			if err != nil {
				t.Fatalf("read login disconnect: %v", err)
			}
			if pkt.packetID != protocol.login.clientboundLoginDisconnect {
				t.Fatalf("disconnect packet id = 0x%02x", pkt.packetID)
			}
			var reason String
			if err := pkt.readFields(&reason); err != nil {
				t.Fatalf("read disconnect reason: %v", err)
			}
			if !strings.Contains(string(reason), "multiplayer.disconnect.unverified_username") {
				t.Fatalf("disconnect reason = %q, want multiplayer.disconnect.unverified_username", reason)
			}

			select {
			case err := <-serverErr:
				if err == nil || !strings.Contains(err.Error(), "authentication rejected") {
					t.Fatalf("server error = %v, want authentication rejected", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("server did not reject the wrong client key")
			}
		})
	}
}

func TestWeakPasswordReason(t *testing.T) {
	for name, tc := range map[string]struct {
		password string
		weak     bool
	}{
		"short":           {"short", true},
		"common":          {"password123456", true},
		"repeated":        {"aaaaaaaaaaaa", true},
		"long_passphrase": {"correct-horse-battery-staple", false},
		"random_mixed":    {"V7m!qZ2#kLp9", false},
	} {
		t.Run(name, func(t *testing.T) {
			reason := WeakPasswordReason(tc.password)
			if (reason != "") != tc.weak {
				t.Fatalf("WeakPasswordReason(%q) = %q, want weak=%v", tc.password, reason, tc.weak)
			}
		})
	}
}

func TestLegacyPasswordLogin26_3Unaffected(t *testing.T) {
	protocol, _ := protocolVersionByNumber(777)
	clientErr, serverErr, recorded := runTestLogin(t, protocol, "legacy-password", "legacy-password")
	if clientErr != nil {
		t.Fatalf("client login failed: %v", clientErr)
	}
	if serverErr != nil {
		t.Fatalf("server login failed: %v", serverErr)
	}
	// 26.3 still sends the old RSA response: encrypted shared secret followed by
	// an encrypted verify token, both length-prefixed Bytes fields.
	reader := bytes.NewReader(recorded)
	for i := 0; i < 2; i++ {
		if _, err := readPacket(reader); err != nil {
			t.Fatalf("read packet %d: %v", i, err)
		}
	}
	pkt, err := readPacket(reader)
	if err != nil {
		t.Fatalf("read key response: %v", err)
	}
	if pkt.packetID != protocol.login.serverboundKey {
		t.Fatalf("key response packet id = 0x%02x, want 0x%02x", pkt.packetID, protocol.login.serverboundKey)
	}
	var encryptedSharedSecret, encryptedVerifyToken Bytes
	if err := pkt.readFields(&encryptedSharedSecret, &encryptedVerifyToken); err != nil {
		t.Fatalf("26.3 key response is not the RSA shape: %v", err)
	}
	if len(encryptedSharedSecret) == 0 || len(encryptedVerifyToken) == 0 {
		t.Fatal("26.3 key response fields are empty")
	}
}

func TestX25519KeyExchangeDerivesSameSecret(t *testing.T) {
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverDER, err := marshalX25519PublicKey(serverKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	clientDER, err := marshalX25519PublicKey(clientKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	parsedServer, err := parseX25519PublicKey(serverDER)
	if err != nil {
		t.Fatal(err)
	}
	parsedClient, err := parseX25519PublicKey(clientDER)
	if err != nil {
		t.Fatal(err)
	}
	serverShared, err := serverKey.ECDH(parsedClient)
	if err != nil {
		t.Fatal(err)
	}
	clientShared, err := clientKey.ECDH(parsedServer)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(serverShared, clientShared) {
		t.Fatal("X25519 shared secrets differ")
	}
}

// runCompressingTestServer speaks the 26.4 login with compression enabled, the
// way a vanilla server does by default: setup_compression only stores the
// threshold, and login_finished's options byte enables the framing after the
// client's uncompressed login_acknowledged.
func runCompressingTestServer(conn net.Conn, protocol protocolVersion, profile loginProfile, password string) ([]byte, error) {
	defer conn.Close()
	if _, err := readPacket(conn); err != nil {
		return nil, fmt.Errorf("read handshake: %w", err)
	}
	if _, err := readPacket(conn); err != nil {
		return nil, fmt.Errorf("read login start: %w", err)
	}

	const salt int64 = 0x0123456789abcdef
	derivedKeys, err := derivePasswordLoginKeys(password, salt, int(protocol.number))
	if err != nil {
		return nil, err
	}
	serverPrivateKey := derivedKeys.serverPrivate
	serverPublicKeyDER := derivedKeys.serverPublicDER
	serverID := String("server")
	serverKeyField := Bytes(serverPublicKeyDER)
	authBoolean := Boolean(true)
	saltField := Long(salt)
	if err := writePacket(conn, protocol.login.clientboundHello, &saltField, &serverID, &serverKeyField, &authBoolean); err != nil {
		return nil, fmt.Errorf("write key request: %w", err)
	}

	pkt, err := readPacket(conn)
	if err != nil {
		return nil, fmt.Errorf("read key response: %w", err)
	}
	if pkt.packetID != protocol.login.serverboundKey {
		return nil, fmt.Errorf("key response id = 0x%02x", pkt.packetID)
	}
	var (
		clientKeyField Bytes
		signature      FixedBytes32
	)
	if err := pkt.readFields(&clientKeyField, &signature); err != nil {
		return nil, fmt.Errorf("read key response fields: %w", err)
	}
	if !bytes.Equal(clientKeyField, derivedKeys.clientPublicDER) {
		return nil, fmt.Errorf("client public key mismatch")
	}
	clientPublicKey, err := parseX25519PublicKey(clientKeyField)
	if err != nil {
		return nil, err
	}
	sharedSecret, err := serverPrivateKey.ECDH(clientPublicKey)
	if err != nil {
		return nil, err
	}
	keys, err := deriveSessionKeys(sharedSecret, salt, int(protocol.number), "server", profile.Username)
	if err != nil {
		return nil, err
	}
	transcript := loginTranscript(int(protocol.number), salt, true, "server", serverPublicKeyDER, profile.Username, clientKeyField)
	if !signaturesEqual(integrityDigest(keys.integritySignature, transcript), signature[:]) {
		return nil, fmt.Errorf("client signature mismatch")
	}
	ivServerToClient, ivClientToServer := javaIVPair(signature[:])

	options := Byte(connectionOptionEncryption)
	if err := writePacket(conn, protocol.login.clientboundApplyOptions, &options); err != nil {
		return nil, fmt.Errorf("write apply options: %w", err)
	}
	pkt, err = readPacket(conn)
	if err != nil {
		return nil, fmt.Errorf("read options applied: %w", err)
	}
	if pkt.packetID != protocol.login.serverboundOptionsApplied || len(pkt.data) != 0 {
		return nil, fmt.Errorf("bad options applied packet: id=0x%02x data=%d", pkt.packetID, len(pkt.data))
	}

	reader, err := newCryptoReaderWithKey(conn, keys.streamBToA, ivClientToServer)
	if err != nil {
		return nil, err
	}
	writer, err := newCryptoWriterWithKey(conn, keys.streamAToB, ivServerToClient)
	if err != nil {
		return nil, err
	}

	threshold := Varint(256)
	if err := writePacket(writer, protocol.login.clientboundLoginCompression, &threshold); err != nil {
		return nil, fmt.Errorf("write setup compression: %w", err)
	}
	sessionID := UUID{9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6}
	username := String(profile.Username)
	finishedOptions := Byte(connectionOptionCompression)
	if err := writePacket(
		writer,
		protocol.login.clientboundLoginFinished,
		&profile.UUID,
		&username,
		&profile.Properties,
		&sessionID,
		&finishedOptions,
	); err != nil {
		return nil, fmt.Errorf("write login finished: %w", err)
	}

	pkt, err = readPacket(reader)
	if err != nil {
		return nil, fmt.Errorf("read login acknowledged: %w", err)
	}
	if err := validateLoginAcknowledgedPacket(pkt, protocol.login.serverboundLoginAcknowledged); err != nil {
		return nil, err
	}

	compressedReader := newCompressionReader(reader)
	compressedWriter := newCompressionWriter(writer)
	if err := writeCustomPayload(compressedWriter, protocol.configuration.clientboundCustomPayload, DefaultDataChannel, []byte("hello")); err != nil {
		return nil, fmt.Errorf("write server payload: %w", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		pkt, err = readPacket(compressedReader)
		if err != nil {
			return nil, fmt.Errorf("read client payload: %w", err)
		}
		if pkt.packetID != protocol.configuration.serverboundCustomPayload {
			continue
		}
		payload, ok, err := parseCustomPayload(pkt, DefaultDataChannel)
		if err != nil {
			return nil, err
		}
		if ok {
			return payload, nil
		}
	}
}

func TestClientHandlesCompressionOptions26_4(t *testing.T) {
	const password = "correct-horse-battery-staple"
	for _, number := range []Varint{778, 779} {
		protocol, _ := protocolVersionByNumber(number)
		t.Run(protocol.name, func(t *testing.T) {
			profile := testLoginProfile()
			clientSide, serverSide := net.Pipe()
			client, err := newClientConn(
				context.Background(),
				context.Background(),
				clientSide,
				protocol,
				[]loginProfile{profile},
				password,
				nil,
				"mc.example",
				nil,
				nil,
				DefaultDataChannel,
				DefaultPaddingChannel,
			)
			if err != nil {
				t.Fatalf("new client conn: %v", err)
			}

			type serverResult struct {
				payload []byte
				err     error
			}
			resultCh := make(chan serverResult, 1)
			go func() {
				payload, err := runCompressingTestServer(serverSide, protocol, profile, password)
				resultCh <- serverResult{payload: payload, err: err}
			}()

			if err := client.handshake(); err != nil {
				t.Fatalf("client handshake: %v", err)
			}
			_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
			received := make([]byte, len("hello"))
			if _, err := io.ReadFull(client, received); err != nil {
				t.Fatalf("read server payload: %v", err)
			}
			if string(received) != "hello" {
				t.Fatalf("server payload = %q, want hello", received)
			}
			if _, err := client.Write([]byte("world")); err != nil {
				t.Fatalf("write client payload: %v", err)
			}

			select {
			case result := <-resultCh:
				if result.err != nil {
					t.Fatalf("server error: %v", result.err)
				}
				if string(result.payload) != "world" {
					t.Fatalf("client payload = %q, want world", result.payload)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for server result")
			}

			_ = clientSide.Close()
			_ = serverSide.Close()
			_ = client.Close()
		})
	}
}

func newYggdrasilMock(t *testing.T, username string) (api string, lastServerID func() string, closeServer func()) {
	t.Helper()
	signingKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate texture signing key: %v", err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(&signingKey.PublicKey)
	if err != nil {
		t.Fatalf("marshal texture public key: %v", err)
	}
	var id UUID
	for i := range id {
		id[i] = byte(0x10 + i)
	}
	idHex := hex.EncodeToString(id[:])
	const texturesValue = "mock-textures-value"
	digest := sha1.Sum([]byte(texturesValue))
	textureSignature, err := rsa.SignPKCS1v15(rand.Reader, signingKey, crypto.SHA1, digest[:])
	if err != nil {
		t.Fatalf("sign textures: %v", err)
	}
	textureSignatureBase64 := base64.StdEncoding.EncodeToString(textureSignature)

	var (
		mu       sync.Mutex
		joinedID string
	)
	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, value any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(value)
	}
	mux.HandleFunc("/authserver/authenticate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, map[string]any{
			"accessToken":       "mock-access-token",
			"clientToken":       "mock-client-token",
			"availableProfiles": []map[string]string{{"id": idHex, "name": username}},
			"selectedProfile":   map[string]string{"id": idHex, "name": username},
		})
	})
	mux.HandleFunc("/authserver/refresh", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{
			"accessToken":     "mock-access-token",
			"clientToken":     "mock-client-token",
			"selectedProfile": map[string]string{"id": idHex, "name": username},
		})
	})
	mux.HandleFunc("/sessionserver/session/minecraft/join", func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			AccessToken     string `json:"accessToken"`
			SelectedProfile string `json:"selectedProfile"`
			ServerID        string `json:"serverId"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if request.AccessToken != "mock-access-token" || request.SelectedProfile != idHex {
			http.Error(w, "bad session", http.StatusForbidden)
			return
		}
		mu.Lock()
		joinedID = request.ServerID
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/sessionserver/session/minecraft/hasJoined", func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		mu.Lock()
		joined := joinedID
		mu.Unlock()
		if query.Get("username") != username || query.Get("serverId") != joined || joined == "" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeJSON(w, map[string]any{
			"id":   idHex,
			"name": username,
			"properties": []map[string]string{{
				"name":      "textures",
				"value":     texturesValue,
				"signature": textureSignatureBase64,
			}},
		})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, map[string]string{
			"signaturePublickey": base64.StdEncoding.EncodeToString(publicDER),
		})
	})

	server := httptest.NewServer(mux)
	return server.URL, func() string {
		mu.Lock()
		defer mu.Unlock()
		return joinedID
	}, server.Close
}

func TestYggdrasilLogin26_4(t *testing.T) {
	const username = "TestUser"
	for _, number := range []Varint{778, 779} {
		protocol, _ := protocolVersionByNumber(number)
		t.Run(protocol.name, func(t *testing.T) {
			api, lastServerID, closeServer := newYggdrasilMock(t, username)
			defer closeServer()

			auth, err := yggdrasilAuthFor(api, username, "yggdrasil-password", "")
			if err != nil {
				t.Fatalf("build yggdrasil auth: %v", err)
			}
			verifier, err := yggdrasilVerifierFor(api)
			if err != nil {
				t.Fatalf("build yggdrasil verifier: %v", err)
			}

			clientSide, serverSide := net.Pipe()
			server, err := wrapConnServer(
				context.Background(),
				serverSide,
				protocol,
				nil,
				"",
				nil,
				nil,
				nil,
				verifier,
				nil,
				"",
				DefaultDataChannel,
				DefaultPaddingChannel,
			)
			if err != nil {
				t.Fatalf("wrap server conn: %v", err)
			}
			server.handshakeWindow = 5 * time.Second
			client, err := newClientConn(
				context.Background(),
				context.Background(),
				clientSide,
				protocol,
				nil,
				"",
				nil,
				"mc.example",
				nil,
				auth,
				DefaultDataChannel,
				DefaultPaddingChannel,
			)
			if err != nil {
				t.Fatalf("new client conn: %v", err)
			}

			var (
				wg        sync.WaitGroup
				clientErr error
				serverErr error
			)
			wg.Add(2)
			go func() {
				defer wg.Done()
				serverErr = server.handshake()
			}()
			go func() {
				defer wg.Done()
				clientErr = client.handshake()
			}()
			done := make(chan struct{})
			go func() {
				wg.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("login handshake timed out")
			}
			if clientErr != nil {
				t.Fatalf("client login failed: %v", clientErr)
			}
			if serverErr != nil {
				t.Fatalf("server login failed: %v", serverErr)
			}

			serverID := lastServerID()
			if len(serverID) != 40 {
				t.Fatalf("session server id = %q (length %d), want 40 Base32Hex characters", serverID, len(serverID))
			}
			for _, c := range serverID {
				if !(c >= '0' && c <= '9') && !(c >= 'A' && c <= 'V') {
					t.Fatalf("session server id %q contains a non-Base32Hex character %q", serverID, c)
				}
			}

			_ = clientSide.Close()
			_ = serverSide.Close()
			_ = client.Close()
			_ = server.Close()
		})
	}
}
