package resolver

import (
	"context"

	D "github.com/miekg/dns"
)

var (
	DefaultService Service
	RealIPService  Service
)

type Service interface {
	ServeMsg(ctx context.Context, msg *D.Msg) (*D.Msg, error)
}

// ServeMsg with a dns.Msg, return resolve dns.Msg
func ServeMsg(ctx context.Context, msg *D.Msg) (*D.Msg, error) {
	return serveMsg(ctx, msg, DefaultService)
}

func serveMsg(ctx context.Context, msg *D.Msg, service Service) (*D.Msg, error) {
	if service != nil {
		return service.ServeMsg(ctx, msg)
	}

	return nil, ErrIPNotFound
}
