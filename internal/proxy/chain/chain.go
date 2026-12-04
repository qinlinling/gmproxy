package chain

import "net/http"

// Middleware is the stable assembly boundary used by M01. Modules provide
// middleware but never reorder the chain themselves.
type Middleware interface {
	Name() string
	Wrap(next http.Handler) http.Handler
}

type named struct {
	name string
	fn   func(http.Handler) http.Handler
}

func (n named) Name() string                        { return n.name }
func (n named) Wrap(next http.Handler) http.Handler { return n.fn(next) }

// Func adapts a function into a named middleware.
func Func(name string, fn func(http.Handler) http.Handler) Middleware {
	return named{name: name, fn: fn}
}

// Chain applies middleware in registration order.
type Chain struct {
	middleware []Middleware
}

func New(middleware ...Middleware) Chain {
	return Chain{middleware: append([]Middleware(nil), middleware...)}
}

func (c Chain) Then(final http.Handler) http.Handler {
	if final == nil {
		final = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "no terminal handler", http.StatusInternalServerError)
		})
	}
	for i := len(c.middleware) - 1; i >= 0; i-- {
		final = c.middleware[i].Wrap(final)
	}
	return final
}

func (c Chain) Names() []string {
	names := make([]string, 0, len(c.middleware))
	for _, middleware := range c.middleware {
		names = append(names, middleware.Name())
	}
	return names
}
