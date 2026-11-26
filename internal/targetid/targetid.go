// Package targetid validates target identifiers shared by configuration and memory.
package targetid

import "regexp"

var (
	id          = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	environment = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

func ValidID(value string) bool { return id.MatchString(value) }

func ValidEnvironment(value string) bool { return value != "unknown" && environment.MatchString(value) }
