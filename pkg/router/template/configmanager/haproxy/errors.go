package haproxy

import (
	"errors"
)

var (
	// ErrServerAlreadyExists is an attempt to add a new backend server whose server name was already used.
	ErrServerAlreadyExists = errors.New("ErrServerAlreadyExists")

	// ErrServerNotFound is an attempt to change a backend server that does not exist.
	ErrServerNotFound = errors.New("ErrServerNotFound")

	// ErrMapKeyNotFound is an attempt to remove a map entry whose key does not exist.
	ErrMapKeyNotFound = errors.New("ErrMapKeyNotFound")

	// ErrHealthCheckNotConfigured is an attempt to enable health check on a backend server whose health check was not configured.
	ErrHealthCheckNotConfigured = errors.New("ErrHealthCheckNotConfigured")
)

// NewError returns an error with message as its text, wrapping kind, so callers can check it with errors.Is().
func NewError(kind error, message string) *responseError {
	return &responseError{
		kind:    kind,
		message: message,
	}
}

type responseError struct {
	kind    error
	message string
}

func (e *responseError) Error() string {
	return e.message
}

func (e *responseError) Unwrap() error {
	return e.kind
}
