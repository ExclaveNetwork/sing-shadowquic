//go:build go1.27

package handshake

import (
	"github.com/exclavenetwork/sing-shadowquic/internal/tls"
)

func setupConfigForClient(conf *tls.Config) *tls.Config {
	return conf
}
