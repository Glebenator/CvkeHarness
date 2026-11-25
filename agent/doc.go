// Package agent is the single-agent loop: it sends the conversation to the
// Primary model, authorizes each requested tool call (tool Effects ->
// authority policy -> grant or approval.Broker), runs the tool, bounds its
// output and streams progress to the CLI.
//
// Plan sections 1 (no 8-role routing) and 2.3/2.7. Implemented by S1-13.
package agent
