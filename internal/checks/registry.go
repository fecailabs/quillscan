package checks

import "github.com/fecailabs/quillscan/internal/engine"

func Default() *engine.Registry {
	return engine.NewRegistry(
		AltSvc{},
		SSE{},
		GraphQL{},
		Secrets{},
		Normalization{},
	)
}
