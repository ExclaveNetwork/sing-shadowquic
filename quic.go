package shadowquic

import (
	"context"
	"net"
	"syscall"

	quic "github.com/exclavenetwork/sing-shadowquic/internal/quic-go"
	"github.com/exclavenetwork/sing-shadowquic/internal/tls"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/network"
)

type Config interface {
	Dial(ctx context.Context, conn net.Conn, config *quic.Config) (*quic.Conn, error)
	DialEarly(ctx context.Context, conn net.Conn, config *quic.Config) (*quic.Conn, error)
}

func SetDesiredBufferSizes(conn any) {
	socket, isSyscallConn := common.Cast[syscall.Conn](conn)
	if !isSyscallConn {
		return
	}
	rawConn, err := socket.SyscallConn()
	if err != nil {
		return
	}
	quic.SetDesiredBufferSizes(rawConn)
}

var _ quic.IOActivityConn = (*syscallConn)(nil)

type syscallConn struct {
	net.Conn
	socket  syscall.Conn
	onRead  func(size int)
	onWrite func(size int)
}

func (c *syscallConn) SyscallConn() (syscall.RawConn, error) {
	return c.socket.SyscallConn()
}

func (c *syscallConn) IOActivityFuncs() (onRead func(size int), onWrite func(size int)) {
	return c.onRead, c.onWrite
}

func (c *syscallConn) Upstream() any {
	return c.Conn
}

func (c *syscallConn) ReaderReplaceable() bool {
	return true
}

func (c *syscallConn) WriterReplaceable() bool {
	return true
}

func withSyscallConn(conn net.Conn) net.Conn {
	reader, readCounters := network.UnwrapCountReader(conn, nil)
	socket, isSyscallConn := reader.(syscall.Conn)
	if !isSyscallConn {
		SetDesiredBufferSizes(conn)
		return conn
	}
	_, writeCounters := network.UnwrapCountWriter(conn, nil)
	return &syscallConn{
		Conn:    conn,
		socket:  socket,
		onRead:  activityFunc(readCounters),
		onWrite: activityFunc(writeCounters),
	}
}

func activityFunc(counters []network.CountFunc) func(size int) {
	if len(counters) == 0 {
		return nil
	}
	return func(size int) {
		for _, counter := range counters {
			counter(int64(size))
		}
	}
}

func quicDial(ctx context.Context, conn net.Conn, config *tls.Config, quicConfig *quic.Config) (*quic.Conn, error) {
	conn = withSyscallConn(conn)
	quicConn, err := quic.DialConn(ctx, conn, config, quicConfig)
	return quicConn, wrapQUICError(err)
}

func quicDialEarly(ctx context.Context, conn net.Conn, config *tls.Config, quicConfig *quic.Config) (*quic.Conn, error) {
	conn = withSyscallConn(conn)
	quicConn, err := quic.DialEarlyConn(ctx, conn, config, quicConfig)
	return quicConn, wrapQUICError(err)
}

type keepSessionKey struct{}

func ContextWithKeepSession(ctx context.Context) context.Context {
	return context.WithValue(ctx, (*keepSessionKey)(nil), true)
}

func KeepSessionFromContext(ctx context.Context) bool {
	keep, _ := ctx.Value((*keepSessionKey)(nil)).(bool)
	return keep
}
