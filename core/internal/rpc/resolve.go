package rpc

import (
	"context"

	"ShaNNCore/gen"
	"ShaNNCore/internal/resolve"
	"github.com/xtls/xray-core/core"
)

func (s *server) ResolveDomains(ctx context.Context, in *gen.ResolveDomainsRequest) (*gen.ResolveDomainsResponse, error) {
	running := currentInstance()
	results, err := resolve.Domains(running, func() (*core.Instance, func(), error) {
		env, err := prepareTestEnv(false, in.GetConfig(), nil, false)
		if err != nil {
			return nil, nil, err
		}
		return env.Instance, env.Close, nil
	}, in.GetDomains())
	if err != nil {
		return nil, err
	}
	response := &gen.ResolveDomainsResponse{}
	for _, result := range results {
		resolved := &gen.ResolvedDomain{Domain: To(result.Domain), Addresses: result.Addresses}
		if result.Error != nil {
			resolved.Error = To(result.Error.Error())
		}
		response.Results = append(response.Results, resolved)
	}
	return response, nil
}
