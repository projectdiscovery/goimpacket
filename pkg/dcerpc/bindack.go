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
	"encoding/binary"
	"fmt"

	"github.com/projectdiscovery/goimpacket/internal/build"
	"github.com/projectdiscovery/goimpacket/pkg/dcerpc/header"
)

// p_cont_def_result_t, DCE 1.1 section 12.6.3.1 / [MS-RPCE] 2.2.2.4.
const (
	bindUserRejection     = 1
	bindResultEntryLen    = 24 // result(2) + reason(2) + transfer_syntax(16+4)
	bindResultListHdrLen  = 4  // n_results(1) + reserved(1) + reserved2(2)
	bindAckSecAddrLenOff  = 8  // offset of sec_addr's length field within the body
	bindAckSecAddrDataOff = 10 // offset of sec_addr's bytes within the body

	// commonHeaderLen is the size of the connection-oriented common header.
	commonHeaderLen = 16
)

var bindResultNames = map[uint16]string{
	header.ContResultAccept:       "acceptance",
	bindUserRejection:             "user_rejection",
	header.ContResultProvReject:   "provider_rejection",
	header.ContResultNegotiateAck: "negotiate_ack",
}

// p_provider_reason_t.
var bindReasonNames = map[uint16]string{
	0: "reason_not_specified",
	1: "abstract_syntax_not_supported",
	2: "proposed_transfer_syntaxes_not_supported",
	3: "local_limit_exceeded",
}

// validateBindAck parses the p_result_list of a bind_ack PDU and returns an
// error if the server rejected a presentation context.
//
// Without this check a rejection reads as a successful bind and the first call
// on the connection faults nca_s_unk_if (0x1c010003), which points at the call
// instead of the bind.
//
// body is the PDU with the 16-byte common header removed. Layout:
//
//	max_xmit(2) || max_recv(2) || assoc_group(4) || sec_addr{ len(2), bytes } ||
//	<pad to 4-byte alignment> ||
//	p_result_list{ n_results(1), reserved(1), reserved2(2), results[n] }
//
// The p_result_list is aligned relative to the start of the PDU. The common
// header is 16 bytes, so body-relative alignment gives the same offset.
//
// A body too short to carry a result list is not treated as an error: the
// point is to catch an explicit rejection, and the callers have their own
// checks for a malformed ack.
func validateBindAck(body []byte) error {
	if len(body) < bindAckSecAddrDataOff {
		return nil
	}
	secLen := int(binary.LittleEndian.Uint16(body[bindAckSecAddrLenOff:bindAckSecAddrDataOff]))
	off := bindAckSecAddrDataOff + secLen
	if pad := off % 4; pad != 0 {
		off += 4 - pad
	}
	if off+bindResultListHdrLen > len(body) {
		build.DebugLog("[D] RPC: BindAck carries no result list (%d bytes)", len(body))
		return nil
	}

	nResults := int(body[off])
	off += bindResultListHdrLen

	for i := 0; i < nResults; i++ {
		if off+bindResultEntryLen > len(body) {
			build.DebugLog("[D] RPC: BindAck result list truncated at context %d", i)
			break
		}
		result := binary.LittleEndian.Uint16(body[off : off+2])
		reason := binary.LittleEndian.Uint16(body[off+2 : off+4])
		off += bindResultEntryLen

		build.DebugLog("[D] RPC: BindAck context %d: result=%d (%s) reason=%d (%s)",
			i, result, bindResultName(result), reason, bindReasonName(reason))

		if result == header.ContResultAccept || result == header.ContResultNegotiateAck {
			continue
		}

		msg := fmt.Sprintf("bind rejected: context %d: %s, %s",
			i, bindResultName(result), bindReasonName(reason))
		if reason == 1 {
			msg += " (interface is not available on this endpoint)"
		}
		return fmt.Errorf("%s", msg)
	}

	return nil
}

// checkFragLength rejects a PDU whose fragment length is smaller than the
// common header, before a caller slices or reads its body.
func checkFragLength(fragLength uint16) error {
	if fragLength < commonHeaderLen {
		return fmt.Errorf("malformed PDU: fragment length %d is smaller than the %d-byte header", fragLength, commonHeaderLen)
	}
	return nil
}

func bindResultName(result uint16) string {
	if name, ok := bindResultNames[result]; ok {
		return name
	}
	return fmt.Sprintf("unknown result 0x%04x", result)
}

func bindReasonName(reason uint16) string {
	if name, ok := bindReasonNames[reason]; ok {
		return name
	}
	return fmt.Sprintf("unknown reason 0x%04x", reason)
}
