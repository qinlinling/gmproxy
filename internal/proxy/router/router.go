package router

import (
	"errors"
	"strings"

	"gmproxy/internal/config"
)

var ErrUnknownModel = errors.New("router: unknown model")

type Route struct {
	Model     string
	Upstream  string
	Endpoint  string
	TimeoutMS int
}

type Router struct {
	byModel map[string]Route
}

func New(policy config.Policy) *Router {
	byModel := make(map[string]Route)
	for _, upstream := range policy.Upstreams {
		for _, model := range upstream.Models {
			key := strings.TrimSpace(model)
			if key == "" {
				continue
			}
			byModel[key] = Route{
				Model:     key,
				Upstream:  strings.TrimSpace(upstream.Name),
				Endpoint:  strings.TrimSpace(upstream.Endpoint),
				TimeoutMS: upstream.TimeoutMS,
			}
		}
	}
	return &Router{byModel: byModel}
}

func (r *Router) Resolve(model string) (Route, error) {
	if r == nil {
		return Route{}, ErrUnknownModel
	}
	route, ok := r.byModel[strings.TrimSpace(model)]
	if !ok {
		return Route{}, ErrUnknownModel
	}
	return route, nil
}

func (r *Router) Models() []string {
	if r == nil {
		return nil
	}
	models := make([]string, 0, len(r.byModel))
	for model := range r.byModel {
		models = append(models, model)
	}
	return models
}
