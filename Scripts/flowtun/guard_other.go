//go:build !darwin

package flowtun

import "github.com/sagernet/sing-tun"

type Guard struct{}

func Prepare(*tun.Options, bool) (Guard, error) { return Guard{}, nil }
func (Guard) Handoff(tun.Tun) error             { return nil }
func (Guard) Ready() error                      { return nil }
