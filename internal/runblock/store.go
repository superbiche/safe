// Package runblock prepares edits to the runner's shared blocklist.
// Matching and enforcement are separate from these management commands.
package runblock

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/strictjson"
)

var errInvalid = errors.New("invalid blocklist")

// Keep the insertion order used by block list. Retain the original JSON
// of unrelated rows, including extension fields and large numbers.
type packages struct {
	order []string
	rows  map[string]json.RawMessage
}

func decode(raw []byte) (map[string]json.RawMessage, packages, error) {
	var p packages
	doc, err := strictjson.ParseObject(raw)
	if err != nil || !utf8.Valid(raw) {
		return nil, p, errInvalid
	}
	d := json.NewDecoder(bytes.NewReader(doc["packages"]))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, p, errInvalid
	}
	p.rows = make(map[string]json.RawMessage)
	for d.More() {
		t, err := d.Token()
		key, ok := t.(string)
		var row json.RawMessage
		if err != nil || !ok || strings.ContainsRune(key, 0) || d.Decode(&row) != nil || row[0] != '{' {
			return nil, p, errInvalid
		}
		p.order = append(p.order, key)
		p.rows[key] = row
	}
	return doc, p, nil
}

func (p packages) encode() (json.RawMessage, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for _, key := range p.order {
		row, ok := p.rows[key]
		if !ok {
			continue
		}
		if b.Len() > 1 {
			b.WriteByte(',')
		}
		k, err := json.Marshal(key)
		if err != nil {
			return nil, err
		}
		b.Write(k)
		b.WriteByte(':')
		b.Write(row)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

func (p *packages) set(key, added string) error {
	if _, ok := p.rows[key]; !ok {
		p.order = append(p.order, key)
	}
	row, err := json.Marshal(struct {
		Added string `json:"added"`
	}{added})
	if err != nil {
		return err
	}
	p.rows[key] = row
	return nil
}

// Edit holds a complete proposed store. The caller publishes it only
// after checking the operation and the corresponding result.
type Edit struct {
	Document map[string]json.RawMessage
	Key      string
	Count    int
	Skipped  []string
}

func Prepare(raw []byte, op, name, today string, input []byte) (Edit, error) {
	doc, p, err := decode(raw)
	if err != nil {
		return Edit{}, err
	}
	var edit Edit
	switch op {
	case "add", "remove":
		key := runcli.BlockName(name)
		// Old stores can contain mixed-case or otherwise noncanonical keys.
		if op == "remove" && p.rows[name] != nil {
			key = name
		}
		if key == "" {
			return Edit{}, errInvalid
		}
		edit.Key = key
		if op == "remove" {
			delete(p.rows, key)
		} else if err := p.set(key, today); err != nil {
			return Edit{}, err
		}
	case "import":
		edit.Skipped, err = p.merge(input, today)
		if err != nil {
			return Edit{}, err
		}
	default:
		return Edit{}, errInvalid
	}
	doc["packages"], err = p.encode()
	if err != nil {
		return Edit{}, err
	}
	edit.Document, edit.Count = doc, len(p.rows)
	return edit, nil
}
