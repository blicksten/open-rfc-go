// SPDX-License-Identifier: Apache-2.0

package rfc

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/oisee/open-rfc-go/internal/appc"
	"github.com/oisee/open-rfc-go/internal/client"
	"github.com/oisee/open-rfc-go/internal/cpic"
	"github.com/oisee/open-rfc-go/internal/gateway"
	"github.com/oisee/open-rfc-go/ni"
)

func TestLogonErrorCarriesSAPsMessage(t *testing.T) {
	cases := []struct {
		name string
		in   *client.LogonReplyError
		want LogonError
	}{
		{"message identity", &client.LogonReplyError{Rejection: &cpic.Rejection{MessageClass: "00", MessageType: "E", MessageNumber: "152", Text: "Refused"}},
			LogonError{MessageClass: "00", MessageType: "E", MessageNumber: "152", Text: "Refused"}},
		{"text only", &client.LogonReplyError{Rejection: &cpic.Rejection{Text: "Refused"}}, LogonError{Text: "Refused"}},
		{"not decoded", &client.LogonReplyError{Rule: "error-preamble", Shape: "0x0103/4"},
			LogonError{UndecodedRule: "error-preamble", UndecodedShape: "0x0103/4"}},
		{"no reason", &client.LogonReplyError{}, LogonError{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := logonError(tc.in)
			if !errors.Is(err, ErrLogonRejected) {
				t.Errorf("not ErrLogonRejected: %v", err)
			}
			var got *LogonError
			if !errors.As(err, &got) {
				t.Fatalf("got %T: %v", err, err)
			}
			if want := fmt.Sprintf("%v: %v", ErrLogonRejected, tc.in); err.Error() != want {
				t.Errorf("Error() = %q, want %q", err, want)
			}
			tc.want.msg = got.msg
			if *got != tc.want {
				t.Errorf("got %+v, want %+v", *got, tc.want)
			}
		})
	}
}

// logonGateway serves one connection per entry of accepted: it answers the
// handshake and the logon, which SAP accepts or refuses with message 00 152. An
// accepted session is closed at its next request.
func logonGateway(t *testing.T, accepted ...bool) (host string, port int) {
	t.Helper()
	must := func(b []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	header := appc.RecordHeaderInput{ConversationID: []byte("CONV0001")}
	field := func(tag cpic.Tag, n int) cpic.Field { return cpic.Field{Tag: uint16(tag), Value: make([]byte, n)} }
	text := func(tag uint16, s string) cpic.Field {
		f := cpic.Field{Tag: tag}
		for i := 0; i < len(s); i++ {
			f.Value = append(f.Value, s[i], 0)
		}
		return f
	}
	refusal := append([]byte{1, 1, 0, 8, 1, 1, 1, 1, 1, 1, 0, 0}, must(cpic.EncodeFieldChain(uint16(cpic.TagStart), []cpic.Field{
		{Tag: uint16(cpic.TagProtocolVersion), Value: []byte{0, 0, 0x0e, 0x0b}},
		field(cpic.TagCapabilities, 11), field(cpic.TagSystemCodePage, 8), field(cpic.TagClientAddress, 30),
		field(cpic.TagPartnerSystem, 18), field(cpic.TagPartnerHost, 34), field(cpic.TagConnectionType, 2),
		field(cpic.TagKernelPatch, 8), field(cpic.TagKernelRelease, 8), field(cpic.TagDestination, 20),
		field(cpic.TagProgram, 16), field(cpic.TagResponseStart, 0),
		text(0x0415, "00"), text(0x0416, "E"), text(0x0417, "152"), field(cpic.TagEnd, 0),
	}, cpic.FieldChainLimits{}))...)
	refusal = append(refusal, 0xff, 0xff)
	success := append([]byte{1, 1, 0, 8, 1, 1, 1, 5, 4, 1, 0, 3}, must(cpic.EncodeFieldChain(uint16(cpic.TagStart), []cpic.Field{
		{Tag: uint16(cpic.TagProtocolVersion), Value: []byte{0, 0, 0x0e, 0x0b}},
		field(cpic.TagCapabilities, 11), field(cpic.TagLogonStatus, 1), field(cpic.TagSystemCodePage, 8), field(cpic.TagEnd, 0),
	}, cpic.FieldChainLimits{}))...)
	success = append(success, 0xff, 0xff)
	logonReply := func(data []byte) []byte {
		logon := make([]byte, appc.RecordHeaderLength, appc.RecordHeaderLength+len(data))
		logon[0], logon[1], logon[31] = appc.ProtocolVersion, byte(appc.FuncSapSend), appc.VectorEndOfMessage|0x08
		copy(logon[40:], header.ConversationID)
		binary.BigEndian.PutUint16(logon[50:], 34048)
		binary.BigEndian.PutUint16(logon[58:], uint16(len(data)))
		binary.BigEndian.PutUint16(logon[78:], 7)
		return append(logon, data...)
	}
	handshake := [][]byte{
		must(gateway.EncodeNormalClient(gateway.NormalClientRecord{
			Address: "127.0.0.1", Service: "srv", CodePage: "4103", GatewayOptionLevel: 15, AppcHeaderVersion: 6,
			AcceptInfo: gateway.AcceptInfoExtendedInitOptions | gateway.AcceptInfoCodePage | gateway.AcceptInfoErrorInfo,
		})),
		must(appc.EncodeControlRecord(appc.ControlRecordInput{RecordHeaderInput: header, FunctionCode: appc.FuncInitialize,
			ExtendedInfo: &appc.ExtendedInfo{ConnectionIndex: 7}})),
		must(appc.EncodeControlRecord(appc.ControlRecordInput{RecordHeaderInput: header, FunctionCode: appc.FuncAllocate})),
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	serve := func(conn net.Conn, accept bool) {
		defer conn.Close()
		reply := logonReply(refusal)
		if accept {
			reply = logonReply(success)
		}
		for _, r := range append(slices.Clone(handshake), reply) {
			frame, err := ni.EncodeFrame(r)
			if err != nil {
				return
			}
			if _, err := conn.Write(frame); err != nil {
				return
			}
		}
		for sent := 0; sent < 2; { // the logon, then the next request
			var size uint32
			if binary.Read(conn, binary.BigEndian, &size) != nil {
				return
			}
			record := make([]byte, size)
			if _, err := io.ReadFull(conn, record); err != nil {
				return
			}
			if record[1] == byte(appc.FuncSapSend) {
				sent++
			}
		}
	}
	go func() {
		for _, accept := range accepted {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			serve(conn, accept)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

// The typed error reaches the caller of Open through the pool.
func TestOpenReturnsLogonError(t *testing.T) {
	host, port := logonGateway(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := Open(ctx, Destination{Host: host, Port: port, Service: "sapdp00", Client: "001", User: "TESTER", Password: "secret"})
	var got *LogonError
	if !errors.As(err, &got) || !errors.Is(err, ErrLogonRejected) {
		t.Fatalf("got %T: %v", err, err)
	}
	if got.MessageClass != "00" || got.MessageType != "E" || got.MessageNumber != "152" {
		t.Errorf("message = %q %q %q, want 00 E 152", got.MessageClass, got.MessageType, got.MessageNumber)
	}
}

// The guard sees every logon: Open's, and the one the pool makes by itself when
// the session has died. A guard that stops after the refusal keeps the third
// from being dialled.
func TestLogonGuardSeesEveryLogon(t *testing.T) {
	host, port := logonGateway(t, true, false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stopped := errors.New("stopped")
	var results []error
	refused := false
	c, err := Open(ctx, Destination{Host: host, Port: port, Service: "sapdp00", Client: "001", User: "TESTER", Password: "secret",
		LogonGuard: func(logon func() error) error {
			if refused {
				return stopped
			}
			err := logon()
			results = append(results, err)
			refused = errors.Is(err, ErrLogonRejected)
			return err
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)

	var refusal *LogonError
	if _, err := c.Call(ctx, "RFC_PING", nil); !errors.As(err, &refusal) || refusal.MessageNumber != "152" {
		t.Errorf("call after the session died: %v, want the refused logon", err)
	}
	if _, err := c.Call(ctx, "RFC_PING", nil); !errors.Is(err, stopped) || errors.Is(err, ErrTransport) {
		t.Errorf("call after the refusal: %v, want the guard's error", err)
	}
	if len(results) != 2 || results[0] != nil || results[1] == nil {
		t.Errorf("logons seen by the guard = %v, want one accepted and one refused", results)
	}
}

// A logon that got no reply says nothing about the credentials, so it has no
// LogonError.
func TestLogonWithoutReplyHasNoLogonError(t *testing.T) {
	err := logonError(context.DeadlineExceeded)
	var got *LogonError
	if errors.As(err, &got) || !errors.Is(err, ErrLogonRejected) {
		t.Errorf("got %T: %v", err, err)
	}
	if want := "rfc: logon rejected: context deadline exceeded"; err.Error() != want {
		t.Errorf("Error() = %q, want %q", err, want)
	}
}
