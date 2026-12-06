package handshake

import (
	"context"

	"github.com/exclavenetwork/sing-shadowquic/internal/tls"
)

// tlsQUICConn abstracts the QUIC-TLS connection driven by cryptoSetup, so the
// client can be backed either by github.com/exclavenetwork/sing-shadowquic/internal/tls or, when parroting Chrome, by uTLS.
//
// github.com/exclavenetwork/sing-shadowquic/internal/tls's *tls.QUICConn satisfies this natively; uTLS is adapted in
// tls_conn_utls.go. Events are normalized to github.com/exclavenetwork/sing-shadowquic/internal/tls types, which works for
// every field except SessionState, whose internals are unexported and therefore
// not convertible between the two libraries. That is why the uTLS path runs with
// session resumption disabled; see newUTLSQUICClient.
type tlsQUICConn interface {
	Start(context.Context) error
	NextEvent() tls.QUICEvent
	HandleData(tls.QUICEncryptionLevel, []byte) error
	SetTransportParameters([]byte)
	SendSessionTicket(tls.QUICSessionTicketOptions) error
	StoreSession(*tls.SessionState) error
	ConnectionState() tls.ConnectionState
	Close() error
}

var _ tlsQUICConn = (*tls.QUICConn)(nil)
