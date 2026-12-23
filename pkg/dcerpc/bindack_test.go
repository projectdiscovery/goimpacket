// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package dcerpc

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/projectdiscovery/goimpacket/pkg/dcerpc/header"
	"github.com/projectdiscovery/goimpacket/pkg/session"
)

type bindResult struct {
	result, reason uint16
}

// bindAckBody builds a bind_ack body (PDU without the common header) with the
// given secondary address and result list.
func bindAckBody(secAddr string, results ...bindResult) []byte {
	b := new(bytes.Buffer)
	binary.Write(b, binary.LittleEndian, uint16(4280)) // max_xmit
	binary.Write(b, binary.LittleEndian, uint16(4280)) // max_recv
	binary.Write(b, binary.LittleEndian, uint32(0x1234))
	binary.Write(b, binary.LittleEndian, uint16(len(secAddr)))
	b.WriteString(secAddr)
	for b.Len()%4 != 0 {
		b.WriteByte(0)
	}
	b.WriteByte(byte(len(results)))
	b.Write([]byte{0, 0, 0})
	for _, r := range results {
		binary.Write(b, binary.LittleEndian, r.result)
		binary.Write(b, binary.LittleEndian, r.reason)
		b.Write(header.TransferSyntaxNDR[:])
		binary.Write(b, binary.LittleEndian, uint32(2))
	}
	return b.Bytes()
}

// bindAckPDU wraps body in a common header of the given type.
func bindAckPDU(pktType uint8, body []byte) []byte {
	b := new(bytes.Buffer)
	binary.Write(b, binary.LittleEndian, header.CommonHeader{
		MajorVersion: 5,
		PacketType:   pktType,
		PacketFlags:  header.FlagFirstFrag | header.FlagLastFrag,
		DataRep:      [4]byte{0x10, 0, 0, 0},
		FragLength:   uint16(16 + len(body)),
		CallID:       1,
	})
	b.Write(body)
	return b.Bytes()
}

func TestValidateBindAck(t *testing.T) {
	accepted := bindAckBody("\\PIPE\\lsass\x00", bindResult{0, 0})
	refused := bindAckBody("135\x00", bindResult{2, 1})

	tests := []struct {
		name    string
		body    []byte
		wantErr []string // substrings, nil means no error
	}{
		{name: "accepted", body: accepted},
		{name: "negotiate ack", body: bindAckBody("135\x00", bindResult{0, 0}, bindResult{3, 3})},
		{
			name:    "refused abstract syntax",
			body:    refused,
			wantErr: []string{"context 0", "provider_rejection", "abstract_syntax_not_supported", "interface is not available on this endpoint"},
		},
		{
			name:    "refused transfer syntax",
			body:    bindAckBody("135\x00", bindResult{2, 2}),
			wantErr: []string{"context 0", "provider_rejection", "proposed_transfer_syntaxes_not_supported"},
		},
		{
			name:    "user rejection reason 1",
			body:    bindAckBody("135\x00", bindResult{1, 1}),
			wantErr: []string{"user_rejection", "interface is not available on this endpoint"},
		},
		{
			name:    "unknown result and reason",
			body:    bindAckBody("135\x00", bindResult{7, 9}),
			wantErr: []string{"unknown result 0x0007", "unknown reason 0x0009"},
		},
		{
			name:    "several contexts one refused",
			body:    bindAckBody("135\x00", bindResult{0, 0}, bindResult{2, 1}, bindResult{0, 0}),
			wantErr: []string{"context 1", "provider_rejection"},
		},
		{
			// 10 + 5 = 15, so one pad byte is needed before the result list.
			name:    "odd secondary address needs padding",
			body:    bindAckBody("1234\x00", bindResult{2, 2}),
			wantErr: []string{"context 0", "proposed_transfer_syntaxes_not_supported"},
		},
		{
			name: "empty secondary address",
			body: bindAckBody("", bindResult{0, 0}),
		},
		{name: "nil body", body: nil},
		{name: "shorter than secondary address length", body: refused[:9]},
		{name: "secondary address runs past end", body: refused[:12]},
		{name: "cut before result list header", body: refused[:16]},
		{name: "cut mid entry", body: refused[:len(refused)-1]},
		{name: "result count larger than list", body: append(bindAckBody("135\x00", bindResult{0, 0})[:16], 5, 0, 0, 0)},
		{name: "huge secondary address length", body: []byte{0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateBindAck(tt.body)
			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("validateBindAck() = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("validateBindAck() = nil, want error containing %q", tt.wantErr)
			}
			for _, s := range tt.wantErr {
				if !strings.Contains(err.Error(), s) {
					t.Errorf("error %q does not contain %q", err, s)
				}
			}
		})
	}
}

// fakeTransport replays a canned server reply and records what was written.
type fakeTransport struct {
	reply   *bytes.Reader
	written bytes.Buffer
}

func newFakeTransport(reply []byte) *fakeTransport {
	return &fakeTransport{reply: bytes.NewReader(reply)}
}

func (f *fakeTransport) Read(b []byte) (int, error)  { return f.reply.Read(b) }
func (f *fakeTransport) Write(b []byte) (int, error) { return f.written.Write(b) }
func (f *fakeTransport) Close() error                { return nil }

func newFakeClient(reply []byte) *Client {
	return &Client{
		Transport: newFakeTransport(reply),
		CallID:    1,
		MaxFrag:   4280,
		Contexts:  make(map[[16]byte]uint16),
	}
}

var testIfUUID = [16]byte{0x78, 0x57, 0x34, 0x12, 0x34, 0x12, 0xcd, 0xab, 0xef, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab}

func testCreds() *session.Credentials {
	return &session.Credentials{Domain: "TEST", Username: "user", Password: "pass"}
}

func TestBindAccepted(t *testing.T) {
	c := newFakeClient(bindAckPDU(header.PktTypeBindAck, bindAckBody("135\x00", bindResult{0, 0})))
	if err := c.Bind(testIfUUID, 1, 0); err != nil {
		t.Fatalf("Bind() = %v, want nil", err)
	}
}

func TestBindRefused(t *testing.T) {
	c := newFakeClient(bindAckPDU(header.PktTypeBindAck, bindAckBody("135\x00", bindResult{2, 1})))
	err := c.Bind(testIfUUID, 1, 0)
	if err == nil {
		t.Fatal("Bind() = nil, want refusal error")
	}
	if !strings.Contains(err.Error(), "abstract_syntax_not_supported") {
		t.Fatalf("Bind() error %q does not name the reason", err)
	}
}

func TestBindWithSyntaxNDR64Refused(t *testing.T) {
	c := newFakeClient(bindAckPDU(header.PktTypeBindAck, bindAckBody("135\x00", bindResult{2, 2})))
	err := c.BindWithSyntax(testIfUUID, 3, 0, header.TransferSyntaxNDR64, 1)
	// tools/getArch reads this substring as "32-bit".
	if err == nil || !strings.Contains(err.Error(), "syntaxes_not_supported") {
		t.Fatalf("BindWithSyntax() = %v, want syntaxes_not_supported", err)
	}
}

func TestBindAuthRefused(t *testing.T) {
	c := newFakeClient(bindAckPDU(header.PktTypeBindAck, bindAckBody("135\x00", bindResult{2, 1})))
	err := c.BindAuth(testIfUUID, 1, 0, testCreds())
	if err == nil || !strings.Contains(err.Error(), "bind rejected") {
		t.Fatalf("BindAuth() = %v, want bind rejected", err)
	}
}

func TestBindAuthMultiRefusedNoStdout(t *testing.T) {
	c := newFakeClient(bindAckPDU(header.PktTypeBindAck, bindAckBody("135\x00", bindResult{0, 0}, bindResult{2, 1})))

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	bindErr := c.BindAuthMulti([]InterfaceBinding{
		{InterfaceUUID: testIfUUID, Major: 1},
		{InterfaceUUID: header.TransferSyntaxNDR, Major: 1},
	}, testCreds())
	os.Stdout = stdout
	w.Close()
	out, _ := io.ReadAll(r)

	if len(out) != 0 {
		t.Errorf("BindAuthMulti wrote to stdout: %q", out)
	}
	if bindErr == nil || !strings.Contains(bindErr.Error(), "context 1") {
		t.Errorf("BindAuthMulti() = %v, want refusal of context 1", bindErr)
	}
}

func TestBindShortFragLength(t *testing.T) {
	short := bindAckPDU(header.PktTypeBindAck, nil)
	binary.LittleEndian.PutUint16(short[8:10], 8) // FragLength below the header size

	binds := map[string]func(c *Client) error{
		"Bind": func(c *Client) error { return c.Bind(testIfUUID, 1, 0) },
		"BindAuth": func(c *Client) error {
			return c.BindAuth(testIfUUID, 1, 0, testCreds())
		},
		"BindAuthMulti": func(c *Client) error {
			return c.BindAuthMulti([]InterfaceBinding{{InterfaceUUID: testIfUUID, Major: 1}}, testCreds())
		},
	}
	for name, bind := range binds {
		t.Run(name, func(t *testing.T) {
			err := bind(newFakeClient(short))
			if err == nil || !strings.Contains(err.Error(), "malformed PDU") {
				t.Fatalf("%s() = %v, want malformed PDU error", name, err)
			}
		})
	}
}
