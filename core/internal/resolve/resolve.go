package resolve

import (
	"context"
	"errors"
	"sync"
	"time"

	dnstypes "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/core"
)

const (
	lookupTimeout     = 5 * time.Second
	lookupConcurrency = 16
)

type Result struct {
	Domain    string
	Addresses []string
	Error     error
}

type ProbeStarter func() (inst *core.Instance, close func(), err error)

func Domains(running *core.Instance, startProbe ProbeStarter, domains []string) ([]Result, error) {
	if len(domains) == 0 {
		return nil, nil
	}
	inst := running
	if inst == nil || inst.DNS == nil {
		var closeProbe func()
		var err error
		inst, closeProbe, err = startProbe()
		if err != nil {
			return nil, err
		}
		defer closeProbe()
	}
	if inst == nil || inst.DNS == nil {
		return nil, errors.New("Xray DNS client is not available")
	}

	results := make([]Result, len(domains))
	semaphore := make(chan struct{}, lookupConcurrency)
	var wg sync.WaitGroup
	for i, domain := range domains {
		wg.Add(1)
		semaphore <- struct{}{}
		go func(idx int, dom string) {
			defer func() {
				<-semaphore
				wg.Done()
			}()
			results[idx] = lookup(inst.Ctx, inst.DNS, dom)
		}(i, domain)
	}
	wg.Wait()
	return results, nil
}

func lookup(ctx context.Context, client dnstypes.Client, domain string) Result {
	result := Result{Domain: domain}
	qctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	ips, _, err := client.LookupIP(qctx, domain, dnstypes.IPOption{IPv4Enable: true, IPv6Enable: true})
	if err != nil {
		result.Error = err
		return result
	}
	for _, ip := range ips {
		result.Addresses = append(result.Addresses, ip.String())
	}
	return result
}
