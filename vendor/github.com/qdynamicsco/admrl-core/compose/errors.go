package compose

import "fmt"

// FieldError describes a caller-fixable problem with a specific request field.
// Returned by custom Unmarshalers and by Validate so the HTTP layer can render
// a precise 400 without leaking internals or guessing at string matching.
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

func (e *FieldError) Error() string {
	if e.Field == "" {
		return e.Message
	}
	return fmt.Sprintf("%s %s", e.Field, e.Message)
}

func fieldErrorf(field, format string, args ...interface{}) *FieldError {
	return &FieldError{Field: field, Message: fmt.Sprintf(format, args...)}
}
