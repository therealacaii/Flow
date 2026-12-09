//go:build !darwin

package dialer

import (
	"context"
	"errors"
	"net"

	M "github.com/sagernet/sing/common/metadata"
)

func flowOnlinkDial(context.Context, net.Dialer, string, M.Socksaddr) (net.Conn, error) {
	return nil, errors.New("Flow IPv6 neighbor dialing is only supported on macOS")
}
