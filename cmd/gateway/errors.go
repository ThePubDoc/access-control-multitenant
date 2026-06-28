package main

import (
	"encoding/json"
	"io"
)

// notWiredBody is the placeholder 503 body for routes whose real handler lands
// in a later plan. It mirrors the D-19 envelope shape (error/message/request_id)
// so clients parse one structure across the edge, even for the placeholder.
type notWiredBody struct {
	Error     string `json:"error"`
	Message   string `json:"message"`
	RequestID string `json:"request_id"`
}

// encodeNotWired writes the placeholder 503 envelope. It surfaces the encode
// error (handled by the caller's deferred write semantics) rather than
// discarding it silently.
func encodeNotWired(w io.Writer, reason, requestID string) error {
	return json.NewEncoder(w).Encode(notWiredBody{
		Error:     "not_implemented",
		Message:   reason,
		RequestID: requestID,
	})
}
