package smb2

import (
	"context"
	"testing"

	. "github.com/projectdiscovery/goimpacket/pkg/third_party/smb2/internal/smb2"
)

func TestPreauthIntegrityKerberosExcludesSuccessResponse(t *testing.T) {
	seed := [64]byte{1, 2, 3}
	req1 := []byte("session-setup-req-1")
	respSuccess := []byte("session-setup-success")

	kerberos := session{preauthIntegrityHashValue: seed}
	kerberos.updatePreauthIntegrity(SHA512, req1)

	buggy := session{preauthIntegrityHashValue: seed}
	buggy.updatePreauthIntegrity(SHA512, req1)
	buggy.updatePreauthIntegrity(SHA512, respSuccess)
	buggy.updatePreauthIntegrity(SHA512, req1)

	if kerberos.preauthIntegrityHashValue == buggy.preauthIntegrityHashValue {
		t.Fatal("hashing the STATUS_SUCCESS response and re-hashing the request must change the SMB 3.1.1 KDF context")
	}

	ntlm := session{preauthIntegrityHashValue: seed}
	ntlm.updatePreauthIntegrity(SHA512, req1)
	ntlm.updatePreauthIntegrity(SHA512, []byte("more-processing"))
	ntlm.updatePreauthIntegrity(SHA512, []byte("session-setup-req-2"))
	if ntlm.preauthIntegrityHashValue == kerberos.preauthIntegrityHashValue {
		t.Fatal("two-leg NTLM preauth hash must differ from single-leg Kerberos hash")
	}
}

func TestEncryptionWithoutCipherReturnsError(t *testing.T) {
	for name, flags := range map[string]uint16{
		"guest":                      SMB2_SESSION_FLAG_IS_GUEST | SMB2_SESSION_FLAG_ENCRYPT_DATA,
		"anonymous":                  SMB2_SESSION_FLAG_IS_NULL | SMB2_SESSION_FLAG_ENCRYPT_DATA,
		"SMB 3.1.1 without a cipher": SMB2_SESSION_FLAG_ENCRYPT_DATA,
	} {
		t.Run(name, func(t *testing.T) {
			c := &conn{account: openAccount(1), outstandingRequests: newOutstandingRequests()}
			c.session = &session{conn: c, sessionFlags: flags}

			if _, err := c.makeRequestResponse(&TreeConnectRequest{Path: `\\host\IPC$`}, nil, context.Background()); err == nil {
				t.Error("sending a request must fail")
			}
			if _, err := c.session.decrypt(make([]byte, 80)); err == nil {
				t.Error("decrypting a response must fail")
			}
		})
	}
}

func TestSignedResponseWithoutVerifierReturnsError(t *testing.T) {
	for name, flags := range map[string]uint16{
		"guest":     SMB2_SESSION_FLAG_IS_GUEST,
		"anonymous": SMB2_SESSION_FLAG_IS_NULL,
	} {
		t.Run(name, func(t *testing.T) {
			c := &conn{}
			c.session = &session{conn: c, sessionFlags: flags, sessionId: 7}

			pkt := make([]byte, 64)
			p := PacketCodec(pkt)
			p.SetProtocolId()
			p.SetStructureSize()
			p.SetFlags(SMB2_FLAGS_SERVER_TO_REDIR | SMB2_FLAGS_SIGNED)
			p.SetMessageId(1)
			p.SetSessionId(7)

			if err := c.tryVerify(pkt, false); err == nil {
				t.Error("verifying a signed response must fail")
			}
		})
	}
}
