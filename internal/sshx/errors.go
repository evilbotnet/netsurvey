package sshx

import (
	"errors"

	"golang.org/x/crypto/ssh/knownhosts"
)

// asKeyError adapts errors.As to the knownhosts.KeyError pointer-to-pointer
// shape used in the host key callback.
func asKeyError(err error, target **knownhosts.KeyError) bool {
	var ke *knownhosts.KeyError
	if errors.As(err, &ke) {
		*target = ke
		return true
	}
	return false
}
