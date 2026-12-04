package admin

import (
	"encoding/json"
	"errors"
	"net/http"
)

type errorBody struct {
	Error errorDetail `json:"error"`
}

type errorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	TraceID string `json:"trace_id"`
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, code, message, traceID string) {
	writeJSON(w, status, errorBody{Error: errorDetail{Code: code, Message: message, TraceID: traceID}})
}

func serviceStatus(err error) (int, string, string) {
	switch {
	case err == nil:
		return http.StatusOK, "", ""
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound, "NOT_FOUND", "resource not found"
	case errors.Is(err, ErrStateTransition):
		return http.StatusConflict, "INVALID_STATE_TRANSITION", "state transition is not allowed"
	case errors.Is(err, ErrForbidden):
		return http.StatusForbidden, "FORBIDDEN", "operation is forbidden"
	case errors.Is(err, ErrInvalidRequest):
		return http.StatusBadRequest, "INVALID_REQUEST", "request is invalid"
	case errors.Is(err, ErrPolicyVersionConflict):
		return http.StatusConflict, "POLICY_VERSION_CONFLICT", "policy version conflict"
	case errors.Is(err, ErrPolicyInvalid):
		return http.StatusBadRequest, "POLICY_INVALID", "policy YAML is invalid"
	case errors.Is(err, ErrServiceUnavailable):
		return http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "dependency unavailable"
	default:
		return http.StatusInternalServerError, "INTERNAL", "internal error"
	}
}

func parseStateAction(segment string) (VKeyState, bool) {
	switch segment {
	case "disable":
		return VKeyDisabled, true
	case "revoke":
		return VKeyRevoked, true
	case "enable":
		return VKeyActive, true
	default:
		return "", false
	}
}

func requestTraceID(r *http.Request) string {
	traceID := r.Header.Get("X-Trace-Id")
	if traceID != "" {
		return traceID
	}
	return newTraceID()
}

func methodNotAllowed(w http.ResponseWriter, traceID string) {
	writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed", traceID)
}

func badRequest(w http.ResponseWriter, traceID, message string) {
	writeError(w, http.StatusBadRequest, "INVALID_REQUEST", message, traceID)
}
