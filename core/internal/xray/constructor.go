package xray

import (
	"bytes"
	"encoding/json"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
)

func buildConfig(config string) (*core.Config, error) {
	conf, err := serial.DecodeJSONConfig(bytes.NewReader([]byte(config)))
	if err != nil {
		return nil, err
	}
	return conf.Build()
}

// CreateXrayInstance builds an Xray instance from JSON without starting it.
func CreateXrayInstance(config string) (*core.Instance, error) {
	cfg, err := buildConfig(config)
	if err != nil {
		return nil, err
	}
	return core.New(cfg)
}

// StartPrimary builds and starts an Xray instance. When enableTracker is true,
// the instance's Dispatcher is wrapped before inbounds are added so every
// proxied connection is counted and visible in QueryConnections.
func StartPrimary(config string, enableTracker bool, prepare func(*core.Instance) error) (*core.Instance, *Tracker, error) {
	cfg, err := buildConfig(config)
	if err != nil {
		return nil, nil, err
	}

	var inbounds []*core.InboundHandlerConfig
	if enableTracker {
		inbounds = cfg.Inbound
		cfg.Inbound = nil
	}

	instance, err := core.New(cfg)
	if err != nil {
		return nil, nil, err
	}

	var tracker *Tracker
	if enableTracker && instance.Dispatcher != nil {
		tracker = NewTracker(instance.Dispatcher)
		instance.Dispatcher = tracker
		for _, ic := range inbounds {
			if err = core.AddInboundHandler(instance, ic); err != nil {
				_ = instance.Close()
				return nil, nil, err
			}
		}
	}

	if prepare != nil {
		if err = prepare(instance); err != nil {
			_ = instance.Close()
			return nil, nil, err
		}
	}

	if err = instance.Start(); err != nil {
		_ = instance.Close()
		return nil, nil, err
	}
	return instance, tracker, nil
}

// StartInstance starts a lightweight Xray instance without connection tracking.
func StartInstance(config string, prepare func(*core.Instance) error) (*core.Instance, error) {
	instance, _, err := StartPrimary(config, false, prepare)
	return instance, err
}

// CheckXrayConfig validates an Xray JSON config without starting an instance.
func CheckXrayConfig(config string) error {
	_, err := buildConfig(config)
	return err
}

// ExtractOutboundTags returns the tags of all outbounds defined in an Xray JSON config.
func ExtractOutboundTags(config string) []string {
	var root struct {
		Outbounds []struct {
			Tag string `json:"tag"`
		} `json:"outbounds"`
	}
	if json.Unmarshal([]byte(config), &root) != nil {
		return nil
	}
	tags := make([]string, 0, len(root.Outbounds))
	for _, ob := range root.Outbounds {
		if ob.Tag != "" {
			tags = append(tags, ob.Tag)
		}
	}
	return tags
}
