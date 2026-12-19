package poodleactive

import (
	"encoding/binary"
	"testing"
)

func TestExtractLastApplicationDataRecord(t *testing.T) {
	first := tlsRecord(0x17, []byte{0x01, 0x02})
	second := tlsRecord(0x17, []byte{0x03, 0x04, 0x05})
	alert := tlsRecord(0x15, []byte{0x02, 0x14})

	data := append(first, alert...)
	data = append(data, second...)

	got, err := extractLastApplicationDataRecord(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(got) != len(second) {
		t.Fatalf("expected last app record length %d, got %d", len(second), len(got))
	}
}

func TestMutateRecord(t *testing.T) {
	record := tlsRecord(0x17, []byte{0x10, 0x11, 0x12, 0x13})

	macMutated, err := mutateRecord(record, mutateMACArea)
	if err != nil {
		t.Fatalf("unexpected error mutating MAC area: %v", err)
	}

	if macMutated[5] == record[5] {
		t.Fatal("expected first payload byte to be mutated")
	}

	paddingMutated, err := mutateRecord(record, mutatePaddingArea)
	if err != nil {
		t.Fatalf("unexpected error mutating padding area: %v", err)
	}

	if paddingMutated[len(paddingMutated)-1] == record[len(record)-1] {
		t.Fatal("expected last payload byte to be mutated")
	}
}

func TestBehaviorSignature(t *testing.T) {
	if behaviorSignature(Behavior{TimedOut: true}) != "timeout" {
		t.Fatal("expected timeout signature")
	}

	if behaviorSignature(Behavior{ConnectionClosed: true}) != "closed" {
		t.Fatal("expected closed signature")
	}

	got := behaviorSignature(Behavior{RecordType: 21, AlertLevel: 2, AlertDescription: 20})
	if got != "21:2:20" {
		t.Fatalf("unexpected signature: %s", got)
	}
}

func tlsRecord(recordType byte, payload []byte) []byte {
	record := make([]byte, 5+len(payload))
	record[0] = recordType
	record[1] = 0x03
	record[2] = 0x03
	binary.BigEndian.PutUint16(record[3:5], uint16(len(payload)))
	copy(record[5:], payload)

	return record
}
