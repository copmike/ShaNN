package rpc

import (
	"ShaNNCore/internal/testenv"
)

func prepareTestEnv(current bool, configJSON string, tags []string, useDefaultOutbound bool) (*testenv.Env, error) {
	if current {
		inst := currentInstance()
		if inst == nil {
			return nil, errInstanceNotRunning
		}
		return testenv.Current(inst, tags, useDefaultOutbound), nil
	}
	return testenv.Prepare(configJSON, tags, useDefaultOutbound, currentEgress)
}
