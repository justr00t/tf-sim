package scrubber

import (
	"encoding/json"
	"fmt"

	"github.com/justr00t/tf-sim/internal/model"
)

const maxRecursionDepth = 512

func scrubStateValue(val any, mask any, customRedactKeys map[string]struct{}, summary *model.ScrubSummary) (any, error) {
	if val == nil {
		return nil, nil
	}
	return walkValue(val, mask, false, false, 0, customRedactKeys, summary)
}

func walkValue(
	val any,
	mask any,
	forceMask bool,
	forceKey bool,
	depth int,
	customRedactKeys map[string]struct{},
	summary *model.ScrubSummary,
) (any, error) {
	if depth > maxRecursionDepth {
		return nil, fmt.Errorf("maximum JSON nesting depth (%d) exceeded", maxRecursionDepth)
	}

	if b, ok := mask.(bool); ok && b {
		forceMask = true
	}

	switch v := val.(type) {
	case nil:
		return nil, nil

	case map[string]any:
		maskMap, _ := mask.(map[string]any)
		out := make(map[string]any, len(v))
		hasCustomKeys := len(customRedactKeys) > 0
		for k, childVal := range v {
			var childMask any
			if maskMap != nil {
				childMask = maskMap[k]
			}
			childForceMask := forceMask
			childForceKey := forceKey
			if !childForceMask {
				if hasCustomKeys || !childForceKey {
					norm := normalizeKey(k)
					if hasCustomKeys {
						_, childForceMask = customRedactKeys[norm]
					}
					if !childForceMask && !childForceKey {
						childForceKey = isBuiltinSensitiveNormalizedKey(norm)
					}
				}
			}

			scrubbedChild, err := walkValue(childVal, childMask, childForceMask, childForceKey, depth+1, customRedactKeys, summary)
			if err != nil {
				return nil, err
			}
			out[k] = scrubbedChild
		}
		return out, nil

	case []any:
		maskSlice, _ := mask.([]any)
		out := make([]any, len(v))
		for i, elem := range v {
			var elemMask any
			if i < len(maskSlice) {
				elemMask = maskSlice[i]
			}
			scrubbedElem, err := walkValue(elem, elemMask, forceMask, forceKey, depth+1, customRedactKeys, summary)
			if err != nil {
				return nil, err
			}
			out[i] = scrubbedElem
		}
		return out, nil

	case string:
		if v == RedactedPlaceholder {
			return RedactedPlaceholder, nil
		}
		if forceMask {
			summary.RedactedByMaskCount++
			return RedactedPlaceholder, nil
		}
		if forceKey {
			summary.RedactedByKeyCount++
			return RedactedPlaceholder, nil
		}
		if isSecretStringValue(v) {
			summary.RedactedByValueCount++
			return RedactedPlaceholder, nil
		}
		return v, nil

	case json.Number, float64, int, int64:
		if forceMask {
			summary.RedactedByMaskCount++
			return RedactedPlaceholder, nil
		}
		if forceKey {
			summary.RedactedByKeyCount++
			return RedactedPlaceholder, nil
		}
		return v, nil

	case bool:
		if forceMask {
			summary.RedactedByMaskCount++
			return RedactedPlaceholder, nil
		}
		return v, nil

	default:
		if forceMask || forceKey {
			summary.RedactedByMaskCount++
			return RedactedPlaceholder, nil
		}
		return v, nil
	}
}

func scrubAfterUnknown(val any) (any, error) {
	if val == nil {
		return nil, nil
	}
	return walkAfterUnknown(val, 0)
}

func walkAfterUnknown(val any, depth int) (any, error) {
	if depth > maxRecursionDepth {
		return nil, fmt.Errorf("maximum JSON nesting depth (%d) exceeded", maxRecursionDepth)
	}

	switch v := val.(type) {
	case nil:
		return nil, nil

	case bool:
		return v, nil

	case map[string]any:
		out := make(map[string]any, len(v))
		for k, child := range v {
			sanitized, err := walkAfterUnknown(child, depth+1)
			if err != nil {
				return nil, err
			}
			out[k] = sanitized
		}
		return out, nil

	case []any:
		out := make([]any, len(v))
		for i, elem := range v {
			sanitized, err := walkAfterUnknown(elem, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = sanitized
		}
		return out, nil

	default:
		return nil, fmt.Errorf("invalid non-boolean value type %T in change.after_unknown", val)
	}
}
