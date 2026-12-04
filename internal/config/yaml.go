package config

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// parseYAML accepts the deliberately small YAML profile used by policy v1.0:
// block maps, block/flow sequences, scalar values, comments and one document.
// Unknown structure is rejected rather than guessed.
func parseYAML(data []byte) (map[string]any, error) {
	text := strings.TrimPrefix(string(data), "\ufeff")
	raw := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	lines := make([]yamlLine, 0, len(raw))
	for i, line := range raw {
		if strings.ContainsRune(line, '\t') {
			return nil, fmt.Errorf("yaml line %d: tabs are not allowed", i+1)
		}
		clean, err := stripYAMLComment(line)
		if err != nil {
			return nil, fmt.Errorf("yaml line %d: %w", i+1, err)
		}
		if strings.TrimSpace(clean) == "" || strings.TrimSpace(clean) == "---" || strings.TrimSpace(clean) == "..." {
			continue
		}
		indent := 0
		for indent < len(clean) && clean[indent] == ' ' {
			indent++
		}
		lines = append(lines, yamlLine{number: i + 1, indent: indent, text: strings.TrimRight(clean[indent:], " ")})
	}
	if len(lines) == 0 {
		return nil, fmt.Errorf("yaml: empty document")
	}
	p := yamlParser{lines: lines}
	value, err := p.parseBlock(lines[0].indent)
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.lines) {
		return nil, fmt.Errorf("yaml line %d: unexpected indentation", p.lines[p.pos].number)
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("yaml: top-level document must be a mapping")
	}
	return object, nil
}

type yamlLine struct {
	number int
	indent int
	text   string
}

type yamlParser struct {
	lines []yamlLine
	pos   int
}

func (p *yamlParser) parseBlock(indent int) (any, error) {
	if p.pos >= len(p.lines) {
		return nil, fmt.Errorf("yaml: missing value")
	}
	if strings.HasPrefix(p.lines[p.pos].text, "- ") || p.lines[p.pos].text == "-" {
		return p.parseSequence(indent)
	}
	return p.parseMapping(indent)
}

func (p *yamlParser) parseMapping(indent int) (any, error) {
	object := make(map[string]any)
	for p.pos < len(p.lines) {
		line := p.lines[p.pos]
		if line.indent < indent {
			break
		}
		if line.indent > indent {
			return nil, fmt.Errorf("yaml line %d: unexpected indentation", line.number)
		}
		if strings.HasPrefix(line.text, "- ") || line.text == "-" {
			return nil, fmt.Errorf("yaml line %d: sequence item where mapping key expected", line.number)
		}
		keyText, valueText, err := splitMapping(line.text)
		if err != nil {
			return nil, fmt.Errorf("yaml line %d: %w", line.number, err)
		}
		key, err := parseYAMLScalarString(keyText)
		if err != nil {
			return nil, fmt.Errorf("yaml line %d: invalid key: %w", line.number, err)
		}
		if _, exists := object[key]; exists {
			return nil, fmt.Errorf("yaml line %d: duplicate key %q", line.number, key)
		}
		p.pos++
		var value any
		if strings.TrimSpace(valueText) == "" {
			if p.pos >= len(p.lines) || p.lines[p.pos].indent <= indent {
				return nil, fmt.Errorf("yaml line %d: key %q has no value", line.number, key)
			}
			value, err = p.parseBlock(p.lines[p.pos].indent)
		} else {
			value, err = parseYAMLValue(valueText)
		}
		if err != nil {
			return nil, fmt.Errorf("yaml line %d: key %q: %w", line.number, key, err)
		}
		object[key] = value
	}
	return object, nil
}

func (p *yamlParser) parseSequence(indent int) (any, error) {
	items := make([]any, 0)
	for p.pos < len(p.lines) {
		line := p.lines[p.pos]
		if line.indent < indent {
			break
		}
		if line.indent > indent {
			return nil, fmt.Errorf("yaml line %d: unexpected indentation", line.number)
		}
		if !strings.HasPrefix(line.text, "- ") && line.text != "-" {
			break
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line.text, "-"))
		p.pos++
		if rest == "" {
			if p.pos >= len(p.lines) || p.lines[p.pos].indent <= indent {
				items = append(items, nil)
				continue
			}
			value, err := p.parseBlock(p.lines[p.pos].indent)
			if err != nil {
				return nil, err
			}
			items = append(items, value)
			continue
		}
		if keyText, valueText, err := splitMapping(rest); err == nil {
			item := make(map[string]any)
			key, err := parseYAMLScalarString(keyText)
			if err != nil {
				return nil, fmt.Errorf("yaml line %d: invalid sequence mapping key: %w", line.number, err)
			}
			if strings.TrimSpace(valueText) == "" {
				if p.pos >= len(p.lines) || p.lines[p.pos].indent <= indent {
					return nil, fmt.Errorf("yaml line %d: key %q has no value", line.number, key)
				}
				value, nestedErr := p.parseBlock(p.lines[p.pos].indent)
				if nestedErr != nil {
					return nil, nestedErr
				}
				item[key] = value
			} else {
				value, nestedErr := parseYAMLValue(valueText)
				if nestedErr != nil {
					return nil, fmt.Errorf("yaml line %d: key %q: %w", line.number, key, nestedErr)
				}
				item[key] = value
			}
			// Remaining mapping entries are indented to align under the first key.
			for p.pos < len(p.lines) && p.lines[p.pos].indent > indent {
				child := p.lines[p.pos]
				childKeyText, childValueText, childErr := splitMapping(child.text)
				if childErr != nil {
					return nil, fmt.Errorf("yaml line %d: %w", child.number, childErr)
				}
				childKey, childErr := parseYAMLScalarString(childKeyText)
				if childErr != nil {
					return nil, fmt.Errorf("yaml line %d: invalid key: %w", child.number, childErr)
				}
				if _, exists := item[childKey]; exists {
					return nil, fmt.Errorf("yaml line %d: duplicate key %q", child.number, childKey)
				}
				p.pos++
				var childValue any
				if strings.TrimSpace(childValueText) == "" {
					if p.pos >= len(p.lines) || p.lines[p.pos].indent <= child.indent {
						return nil, fmt.Errorf("yaml line %d: key %q has no value", child.number, childKey)
					}
					childValue, childErr = p.parseBlock(p.lines[p.pos].indent)
				} else {
					childValue, childErr = parseYAMLValue(childValueText)
				}
				if childErr != nil {
					return nil, fmt.Errorf("yaml line %d: key %q: %w", child.number, childKey, childErr)
				}
				item[childKey] = childValue
			}
			items = append(items, item)
			continue
		}
		value, err := parseYAMLValue(rest)
		if err != nil {
			return nil, fmt.Errorf("yaml line %d: %w", line.number, err)
		}
		items = append(items, value)
	}
	return items, nil
}

func parseYAMLValue(text string) (any, error) {
	text = strings.TrimSpace(text)
	if strings.HasPrefix(text, "[") {
		if !strings.HasSuffix(text, "]") {
			return nil, fmt.Errorf("unterminated flow sequence")
		}
		inner := strings.TrimSpace(text[1 : len(text)-1])
		if inner == "" {
			return []any{}, nil
		}
		parts := splitFlow(inner)
		items := make([]any, 0, len(parts))
		for _, part := range parts {
			value, err := parseYAMLValue(part)
			if err != nil {
				return nil, err
			}
			items = append(items, value)
		}
		return items, nil
	}
	if strings.HasPrefix(text, "{") {
		if !strings.HasSuffix(text, "}") {
			return nil, fmt.Errorf("unterminated flow mapping")
		}
		inner := strings.TrimSpace(text[1 : len(text)-1])
		object := make(map[string]any)
		if inner == "" {
			return object, nil
		}
		for _, part := range splitFlow(inner) {
			keyText, valueText, err := splitMapping(part)
			if err != nil {
				return nil, err
			}
			key, err := parseYAMLScalarString(keyText)
			if err != nil {
				return nil, err
			}
			if _, exists := object[key]; exists {
				return nil, fmt.Errorf("duplicate key %q", key)
			}
			value, err := parseYAMLValue(valueText)
			if err != nil {
				return nil, err
			}
			object[key] = value
		}
		return object, nil
	}
	return parseYAMLScalar(text)
}

func parseYAMLScalar(text string) (any, error) {
	if text == "" || text == "null" || text == "~" {
		return nil, nil
	}
	if strings.HasPrefix(text, "\"") || strings.HasPrefix(text, "'") {
		return parseYAMLScalarString(text)
	}
	switch strings.ToLower(text) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	if i, err := strconv.ParseInt(text, 10, 64); err == nil {
		return int(i), nil
	}
	if f, err := strconv.ParseFloat(text, 64); err == nil {
		return f, nil
	}
	return text, nil
}

func parseYAMLScalarString(text string) (string, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return "", fmt.Errorf("empty scalar")
	}
	if strings.HasPrefix(text, "\"") {
		value, err := strconv.Unquote(text)
		if err != nil {
			return "", err
		}
		return value, nil
	}
	if strings.HasPrefix(text, "'") {
		if len(text) < 2 || !strings.HasSuffix(text, "'") {
			return "", fmt.Errorf("unterminated single-quoted scalar")
		}
		return strings.ReplaceAll(text[1:len(text)-1], "''", "'"), nil
	}
	return text, nil
}

func splitMapping(text string) (string, string, error) {
	depth := 0
	single := false
	double := false
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\'':
			if !double {
				single = !single
			}
		case '"':
			if !single && (i == 0 || text[i-1] != '\\') {
				double = !double
			}
		case '[', '{':
			if !single && !double {
				depth++
			}
		case ']', '}':
			if !single && !double {
				depth--
			}
		case ':':
			if !single && !double && depth == 0 && (i+1 == len(text) || text[i+1] == ' ') {
				key := strings.TrimSpace(text[:i])
				value := strings.TrimSpace(text[i+1:])
				if key == "" {
					return "", "", fmt.Errorf("mapping key is empty")
				}
				return key, value, nil
			}
		}
	}
	return "", "", fmt.Errorf("mapping entry is missing ':'")
}

func splitFlow(text string) []string {
	parts := make([]string, 0)
	start := 0
	depth := 0
	single := false
	double := false
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\'':
			if !double {
				single = !single
			}
		case '"':
			if !single && (i == 0 || text[i-1] != '\\') {
				double = !double
			}
		case '[', '{':
			if !single && !double {
				depth++
			}
		case ']', '}':
			if !single && !double {
				depth--
			}
		case ',':
			if !single && !double && depth == 0 {
				parts = append(parts, strings.TrimSpace(text[start:i]))
				start = i + 1
			}
		}
	}
	parts = append(parts, strings.TrimSpace(text[start:]))
	return parts
}

func stripYAMLComment(line string) (string, error) {
	single := false
	double := false
	depth := 0
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !double {
				single = !single
			}
		case '"':
			if !single && (i == 0 || line[i-1] != '\\') {
				double = !double
			}
		case '[', '{':
			if !single && !double {
				depth++
			}
		case ']', '}':
			if !single && !double {
				depth--
			}
		case '#':
			if !single && !double && depth == 0 && (i == 0 || unicode.IsSpace(rune(line[i-1]))) {
				return line[:i], nil
			}
		}
	}
	if single || double {
		return "", fmt.Errorf("unterminated quote")
	}
	return line, nil
}

func decodePolicy(object map[string]any) (Policy, error) {
	var policy Policy
	data, err := json.Marshal(object)
	if err != nil {
		return Policy{}, fmt.Errorf("normalize yaml: %w", err)
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&policy); err != nil {
		return Policy{}, fmt.Errorf("decode policy: %w", err)
	}
	return policy, nil
}
