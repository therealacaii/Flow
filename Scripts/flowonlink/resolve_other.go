//go:build !darwin

package flowonlink

import (
	"context"
	"errors"
	"net/netip"
)

func Resolve(context.Context, netip.Addr, int) (netip.Addr, netip.Addr, error) {
	return netip.Addr{}, netip.Addr{}, errors.New("Flow IPv6 neighbors require macOS")
}
