// Applies the shared input guards to onboarding wizard fields.

package tui

import tea "github.com/charmbracelet/bubbletea"

func (v *OnboardingView) editField(ptr *string, k tea.KeyMsg, maxLen int, kind inputField) bool {
	changed, refused := guardedEdit(ptr, k, maxLen, kind)
	switch refused {
	case refusedSecret:
		v.refuseSecret(ptr, kind)
	case refusedMultiline:
		v.stepErr = "Paste a single line (" + kind.want() + "). The field was cleared."
	case refusedEnvName:
		v.stepErr = "Paste only the variable name: a capital letter, then capitals, digits or _ (for example OPENAI_API_KEY). The field was cleared."
	default:
		if changed {
			v.stepErr = ""
		}
	}
	return changed
}

func (v *OnboardingView) refuseSecret(ptr *string, kind inputField) {
	*ptr = ""
	v.stepErr = "That looks like an API key. CvkeHarness never stores raw keys — enter " + kind.want() + " instead. The field was cleared."
}
