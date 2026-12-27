// Recognizes curl and wget calls that reach only this machine and name no credential.

package shell

import (
	"net/netip"
	"slices"
	"strings"
)

type transferOptions struct {
	grammar optGrammar
	plain   []string
}

var loopbackOptions = map[string]transferOptions{
	"curl": {
		grammar: valueOptions("AbcCdDeEFHKmoPQrtTuUwxXyYz", "data", "data-ascii", "data-binary", "data-raw", "data-urlencode", "json", "form",
			"form-string", "upload-file", "output", "header", "request", "user-agent", "referer", "write-out", "url", "max-time",
			"connect-timeout", "retry", "retry-delay", "retry-max-time"),
		plain: []string{"A", "d", "e", "f", "F", "g", "G", "H", "i", "I", "k", "L", "m", "N", "o", "O", "s", "S", "T", "v", "w", "X", "#", "0", "1", "2", "4", "6",
			"--data", "--data-ascii", "--data-binary", "--data-raw", "--data-urlencode", "--json", "--form", "--form-string", "--upload-file", "--output",
			"--header", "--request", "--user-agent", "--referer", "--write-out", "--url", "--max-time", "--connect-timeout", "--retry", "--retry-delay",
			"--retry-max-time", "--retry-connrefused", "--retry-all-errors", "--fail", "--fail-with-body", "--fail-early", "--get", "--globoff", "--head",
			"--include", "--insecure", "--location", "--no-buffer", "--no-progress-meter", "--remote-name", "--silent", "--show-error", "--verbose",
			"--compressed", "--http1.1", "--http2", "--ipv4", "--ipv6"},
	},
	"wget": {
		grammar: valueOptions("OoaPUtTwQiBeADRIXl", "post-file", "body-file", "post-data", "body-data", "header", "method", "output-document",
			"user-agent", "timeout", "tries"),
		plain: []string{"n", "O", "q", "S", "t", "T", "U", "v", "--post-file", "--body-file", "--post-data", "--body-data", "--header", "--method",
			"--output-document", "--user-agent", "--timeout", "--tries", "--quiet", "--no-verbose", "--spider", "--server-response", "--content-on-error"},
	},
}

func loopbackTransfer(key string, args []string) bool {
	known, ok := loopbackOptions[key]
	if !ok {
		return false
	}
	opts, places := scanPermuted(known.grammar, args)
	for _, o := range opts {
		if !slices.Contains(known.plain, o.name) {
			return false
		}
		if o.name == "--url" {
			places = append(places, o.value)
		}
	}
	return len(places) > 0 && !slices.ContainsFunc(places, func(place string) bool { return !loopbackURL(place) })
}

func loopbackURL(place string) bool {
	if scheme, rest, ok := strings.Cut(place, "://"); ok {
		if scheme = strings.ToLower(scheme); scheme != "http" && scheme != "https" {
			return false
		}
		place = rest
	}
	if end := strings.IndexAny(place, "/?#"); end >= 0 {
		place = place[:end]
	}
	if strings.ContainsAny(place, `@\`+dynMark) {
		return false
	}
	host := strings.ToLower(destinationHost(place))
	address, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && address.IsLoopback()
}
