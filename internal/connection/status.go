// Defines connection status states, user-facing labels, and display tones.

package connection

type State int

const (
	NotSetUp State = iota
	SavedNotChecked
	Checking
	KeyWorks
	Rejected
	Unreachable
	Working
	Broken
)

type Tone int

const (
	ToneMuted Tone = iota
	ToneOK
	ToneWarn
	ToneDanger
)

func (s State) Label() string {
	switch s {
	case NotSetUp:
		return "Not set up"
	case SavedNotChecked:
		return "Saved, not checked"
	case Checking:
		return "Checking"
	case KeyWorks:
		return "Key works"
	case Rejected:
		return "Rejected"
	case Unreachable:
		return "Not reachable"
	case Working:
		return "Working"
	case Broken:
		return "Can't connect"
	default:
		return ""
	}
}

func (s State) Tone() Tone {
	switch s {
	case KeyWorks, Working:
		return ToneOK
	case SavedNotChecked, Unreachable:
		return ToneWarn
	case Rejected, Broken:
		return ToneDanger
	default:
		return ToneMuted
	}
}
