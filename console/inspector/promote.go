package inspector

import (
	"encoding/json"
	"errors"

	"slices"

	"github.com/andreeyka/llm-guard/engine/domain"
)

type promotionIDs []domain.RuleID

func (ids promotionIDs) valid() bool {
	return len(ids) > 0 && !slices.Contains(ids, "")
}

// Only omission selects every entry. An explicit selection must contain an ID.
func (ids *promotionIDs) UnmarshalJSON(data []byte) error {
	var selected []domain.RuleID
	if err := json.Unmarshal(data, &selected); err != nil {
		return err
	}
	*ids = selected
	if !ids.valid() {
		return errors.New("invalid promotion ids")
	}
	return nil
}
