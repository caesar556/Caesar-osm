package main

import (
	"caesar-osm/modules/ctf"
	reconengine "caesar-osm/modules/engines/recon"
	webengine "caesar-osm/modules/engines/web"
	"caesar-osm/modules/exploitation"
	"caesar-osm/modules/recon"
	"caesar-osm/modules/reverse"
	"caesar-osm/modules/runtime"
	"caesar-osm/modules/webresearch"
)

// newDefaultEngineRegistry registers all specialized security engines behind
// the shared runtime.Engine contract (§3, §5, §14.1).
func newDefaultEngineRegistry(rm *recon.Map) *runtime.EngineRegistry {
	reg := runtime.NewEngineRegistry()
	_ = reg.Register(reconengine.New(rm))
	_ = reg.Register(webengine.New())
	_ = reg.Register(reverse.New())
	_ = reg.Register(exploitation.NewRuntimeEngine())
	_ = reg.Register(webresearch.NewRuntimeEngine())
	_ = reg.Register(ctf.New())
	return reg
}
