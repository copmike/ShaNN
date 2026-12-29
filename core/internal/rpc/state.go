package rpc

import (
	"sync"

	"ShaNNCore/internal/process"
	"ShaNNCore/internal/xray"

	"github.com/xtls/xray-core/core"
)

// Serializes Start against Stop: the dispatcher gives every request its own goroutine.
var lifecycleMu sync.Mutex

// Guards the instance pointers; never held across Start/Close.
var stateMu sync.RWMutex

var xrayInstance *core.Instance

var xrayTracker *xray.Tracker

// Reached only from Start/Stop, i.e. always under lifecycleMu.
var extraProcess *process.Process

func currentInstance() *core.Instance {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return xrayInstance
}

func currentTracker() *xray.Tracker {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return xrayTracker
}

func currentState() (*core.Instance, *xray.Tracker) {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return xrayInstance, xrayTracker
}

func setInstance(inst *core.Instance, tracker *xray.Tracker) {
	stateMu.Lock()
	defer stateMu.Unlock()
	xrayInstance = inst
	xrayTracker = tracker
}

func liveXrayInstances() []*core.Instance {
	stateMu.RLock()
	inst := xrayInstance
	stateMu.RUnlock()
	if inst == nil {
		return nil
	}
	return []*core.Instance{inst}
}
