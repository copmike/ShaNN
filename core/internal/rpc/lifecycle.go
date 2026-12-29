package rpc

import (
	"context"
	"fmt"
	"log"
	"runtime"
	"strings"

	"ShaNNCore/gen"
	"ShaNNCore/internal/probe"
	"ShaNNCore/internal/process"
	"ShaNNCore/internal/xray"

	"github.com/google/shlex"
)

func (s *server) Start(ctx context.Context, in *gen.LoadConfigReq) (out *gen.ErrorResp, _ error) {
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()

	if currentInstance() != nil {
		return &gen.ErrorResp{Error: To("instance already started")}, nil
	}

	var err error
	started := false

	defer func() {
		out = &gen.ErrorResp{}
		if err != nil {
			out.Error = To(err.Error())
		}
		if !started {
			stopInstance()
		}
	}()

	coreConfig := in.GetCoreConfig()
	if debugLog {
		log.Println("Start:", coreConfig)
	}

	if in.GetNeedExtraProcess() {
		args, e := shlex.Split(in.GetExtraProcessArgs())
		if e != nil {
			err = fmt.Errorf("failed to parse args: %w", e)
			return
		}
		var extraConfPath, extraCleanupPath string
		if in.ExtraProcessConf != nil {
			extraConfPath, extraCleanupPath, e = process.CreateExtraConfig(*in.ExtraProcessConf)
			if e != nil {
				err = fmt.Errorf("failed to create extra.conf: %w", e)
				return
			}
			for idx, arg := range args {
				if strings.Contains(arg, "%s") {
					args[idx] = fmt.Sprintf(arg, extraConfPath)
					break
				}
			}
		}

		extraProcess = process.NewProcess(in.GetExtraProcessPath(), args, in.GetExtraNoOut())
		extraProcess.SetCleanupPath(extraCleanupPath)
		err = extraProcess.Start()
		if err != nil {
			return
		}
	}

	inst, tracker, err := xray.StartPrimary(coreConfig, !in.GetDisableStats(), xray.Preparer(currentEgress))
	if err != nil {
		return
	}
	probe.RegisterXrayProbeRoutes(inst, probe.CollectXrayProbeRoutes(coreConfig))
	setInstance(inst, tracker)

	started = true
	return
}

func (s *server) Stop(ctx context.Context, in *gen.EmptyReq) (*gen.ErrorResp, error) {
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()
	stopInstance()
	return &gen.ErrorResp{}, nil
}

func stopInstance() {
	if inst, tracker := currentState(); inst != nil {
		setInstance(nil, nil)
		probe.UnregisterXrayProbeRoutes(inst)
		if tracker != nil {
			_ = tracker.Close()
		}
		_ = inst.Close()
	}

	if extraProcess != nil {
		extraProcess.Stop()
		extraProcess = nil
	}
}

func (s *server) CheckConfig(ctx context.Context, in *gen.LoadConfigReq) (out *gen.ErrorResp, _ error) {
	out = &gen.ErrorResp{}
	defer func() {
		if r := recover(); r != nil {
			buf := make([]byte, 4096)
			n := runtime.Stack(buf, false)
			log.Printf("CheckConfig panic: %v\n%s", r, buf[:n])
			out.Error = To(fmt.Sprintf("CheckConfig panic: %v", r))
		}
	}()
	if err := xray.CheckXrayConfig(in.GetCoreConfig()); err != nil {
		out.Error = To(err.Error())
	}
	return
}

func (s *server) GenWgKeyPair(ctx context.Context, _ *gen.EmptyReq) (*gen.GenWgKeyPairResponse, error) {
	priv, pub, err := generateWgKeyPair()
	if err != nil {
		return &gen.GenWgKeyPairResponse{Error: To(err.Error())}, nil
	}
	return &gen.GenWgKeyPairResponse{
		PrivateKey: To(priv),
		PublicKey:  To(pub),
	}, nil
}
