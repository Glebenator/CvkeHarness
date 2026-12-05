// Parses provider model lists and filters them down to chat models.

package connection

import (
	"encoding/json"
	"slices"
	"strings"
	"unicode"
)

var nonChatMarkers = []string{"embedding", "whisper", "tts", "dall-e", "moderation", "audio", "realtime", "transcribe", "image"}

func ChatModels(providerID string, ids []string) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if strings.IndexFunc(id, unicode.IsControl) >= 0 {
			continue
		}
		if id = strings.TrimSpace(id); id == "" {
			continue
		}
		if providerID == "openai" && nonChatModel(id) {
			continue
		}
		out = append(out, id)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func nonChatModel(id string) bool {
	lower := strings.ToLower(id)
	for _, marker := range nonChatMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func parseModelIDs(body []byte) ([]string, bool) {
	var list struct {
		Data *[]struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &list); err != nil || list.Data == nil {
		return nil, false
	}
	ids := make([]string, 0, len(*list.Data))
	for _, m := range *list.Data {
		ids = append(ids, m.ID)
	}
	return ids, true
}
