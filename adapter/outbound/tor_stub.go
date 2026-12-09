//go:build no_tor

package outbound

import "fmt"

type Tor struct {
	*Base
}

func NewTor(TorOption) (*Tor, error) {
	return nil, fmt.Errorf("Tor support is disabled by \"no_tor\" build tag")
}
