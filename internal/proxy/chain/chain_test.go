package chain

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestChainOrderAndNames(t *testing.T) {
	var order []string
	a := Func("a", func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			order = append(order, "a")
			next.ServeHTTP(w, r)
		})
	})
	b := Func("b", func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			order = append(order, "b")
			next.ServeHTTP(w, r)
		})
	})
	c := New(a, b)
	if got := c.Names(); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("names=%v", got)
	}
	h := c.Then(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		order = append(order, "final")
		w.WriteHeader(http.StatusNoContent)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNoContent || len(order) != 3 || order[0] != "a" || order[1] != "b" || order[2] != "final" {
		t.Fatalf("code=%d order=%v", rec.Code, order)
	}
}
