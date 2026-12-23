package proxy

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode"
)

type rpcRequest struct {
	method    string
	toolName  string
	arguments json.RawMessage
}

func parseRPCRequest(body []byte) (rpcRequest, bool) {
	request := rpcRequest{method: "?"}
	body = bytes.Trim(body, " \t\r\n")
	if len(body) == 0 {
		return request, true
	}
	// Batch requests cannot be authorized by the per-request gates.
	// Validate syntax and nesting before walking the keys.
	if body[0] != '{' || !json.Valid(body) {
		return request, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if !validateRPCKeys(dec, envelopeKeys) {
		return request, false
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return request, false
	}
	request.method = ""
	if method := fields["method"]; method != nil && json.Unmarshal(method, &request.method) != nil {
		return request, false
	}
	if params := fields["params"]; request.method == "tools/call" && params != nil {
		var tool map[string]json.RawMessage
		if err := json.Unmarshal(params, &tool); err != nil {
			return request, false
		}
		if name := tool["name"]; name != nil && json.Unmarshal(name, &request.toolName) != nil {
			return request, false
		}
		request.arguments = tool["arguments"]
	}
	return request, true
}

type rpcKeyScope uint8

const (
	ordinaryKeys rpcKeyScope = iota
	envelopeKeys
	parameterKeys
)

func validateRPCKeys(dec *json.Decoder, scope rpcKeyScope) bool {
	token, err := dec.Token()
	if err != nil {
		return false
	}
	switch token {
	case json.Delim('{'):
		seen := make(map[string]struct{})
		for dec.More() {
			token, err := dec.Token()
			key, ok := token.(string)
			if err != nil || !ok {
				return false
			}
			comparisonKey := key
			if scope != ordinaryKeys {
				comparisonKey = foldRPCKey(key)
			}
			if _, duplicate := seen[comparisonKey]; duplicate {
				return false
			}
			seen[comparisonKey] = struct{}{}
			if key != comparisonKey && (scope == envelopeKeys && (comparisonKey == "method" || comparisonKey == "params") ||
				scope == parameterKeys && (comparisonKey == "name" || comparisonKey == "arguments")) {
				return false
			}
			childScope := ordinaryKeys
			if scope == envelopeKeys && key == "params" {
				childScope = parameterKeys
			}
			if !validateRPCKeys(dec, childScope) {
				return false
			}
		}
	case json.Delim('['):
		for dec.More() {
			if !validateRPCKeys(dec, ordinaryKeys) {
				return false
			}
		}
	default:
		return true
	}
	_, err = dec.Token()
	return err == nil
}

// Match encoding/json's Unicode case equivalence, not just ASCII casing.
func foldRPCKey(key string) string {
	return strings.Map(func(r rune) rune {
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				if next >= 'A' && next <= 'Z' {
					return next + ('a' - 'A')
				}
				return next
			}
			r = next
		}
	}, key)
}
