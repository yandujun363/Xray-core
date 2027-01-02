package xmc

import (
	"bytes"
	"io"
	"sync"
	"testing"
)

// newTestTickStream builds a stream without starting its tick and keep-alive
// loops, so a test can drive flushTick itself and inspect the wire bytes.
func newTestTickStream(isClient bool, w io.Writer) *tickStream {
	version, ok := protocolVersionByNumber(Varint(777))
	if !ok {
		panic("test needs the 26.3 protocol row")
	}
	s := &tickStream{
		reader:         bytes.NewReader(nil),
		writer:         w,
		isClient:       isClient,
		packetIDs:      version.configuration,
		dataChannel:    "xmc:data",
		paddingChannel: "xmc:pad",
		done:           make(chan struct{}),
	}
	s.queueCond = sync.NewCond(&s.queueMu)
	return s
}

func readCustomPayloads(t *testing.T, wire []byte) (data [][]byte, padding int) {
	t.Helper()
	r := bytes.NewReader(wire)
	for r.Len() > 0 {
		packet, err := readPacket(r)
		if err != nil {
			t.Fatalf("read packet: %v", err)
		}
		if payload, ok, err := parseCustomPayload(packet, "xmc:data"); err != nil {
			t.Fatalf("parse data payload: %v", err)
		} else if ok {
			data = append(data, payload)
			continue
		}
		if _, ok, err := parseCustomPayload(packet, "xmc:pad"); err != nil {
			t.Fatalf("parse padding payload: %v", err)
		} else if ok {
			padding++
			continue
		}
		t.Fatalf("unexpected packet id %d on the wire", packet.packetID)
	}
	return data, padding
}

func TestTickStreamClientWritesImmediately(t *testing.T) {
	var out bytes.Buffer
	s := newTestTickStream(true, &out)
	payload := []byte("client to server")

	n, err := s.Write(payload)
	if err != nil {
		t.Fatalf("write: %v", err)
	}
	if n != len(payload) {
		t.Fatalf("write returned %d, want %d", n, len(payload))
	}

	data, padding := readCustomPayloads(t, out.Bytes())
	if len(data) != 1 || !bytes.Equal(data[0], payload) {
		t.Fatalf("client data payloads = %q, want one %q", data, payload)
	}
	if padding != 0 {
		t.Fatalf("client write emitted %d padding packets, want 0", padding)
	}
}

func TestTickStreamServerBatchesUntilTick(t *testing.T) {
	var out bytes.Buffer
	s := newTestTickStream(false, &out)
	payload := []byte("server to client")

	if _, err := s.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("server wrote %d bytes before the tick, want 0", out.Len())
	}

	if err := s.flushTick(); err != nil {
		t.Fatalf("flush tick: %v", err)
	}
	data, padding := readCustomPayloads(t, out.Bytes())
	if len(data) != 1 || !bytes.Equal(data[0], payload) {
		t.Fatalf("server data payloads = %q, want one %q", data, payload)
	}
	if padding != 1 {
		t.Fatalf("server tick emitted %d padding packets, want 1", padding)
	}
}

func TestTickStreamClientTickKeepsPadding(t *testing.T) {
	var out bytes.Buffer
	s := newTestTickStream(true, &out)
	if _, err := s.Write([]byte("data")); err != nil {
		t.Fatalf("write: %v", err)
	}
	out.Reset()

	if err := s.flushTick(); err != nil {
		t.Fatalf("flush tick: %v", err)
	}
	data, padding := readCustomPayloads(t, out.Bytes())
	if len(data) != 0 {
		t.Fatalf("client tick emitted %d data payloads, want 0", len(data))
	}
	if padding != 1 {
		t.Fatalf("client tick emitted %d padding packets, want 1", padding)
	}
}
