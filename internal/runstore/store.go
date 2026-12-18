// Package runstore prepares ordered edits to the runner’s package stores.
// Matching and enforcement are separate from these management commands.
package runstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/strictjson"
)

var errInvalid = errors.New("invalid package store")

// Keep the insertion order used by the list commands. Retain the original JSON
// of unrelated rows, including extension fields and large numbers.
type packages struct {
	order []string
	rows  map[string]json.RawMessage
}

func decode(raw []byte) (map[string]json.RawMessage, packages, error) {
	doc, p, err := decodeRows(raw)
	if err != nil {
		return nil, packages{}, err
	}
	for _, row := range p.rows {
		if row[0] != '{' {
			return nil, packages{}, errInvalid
		}
	}
	return doc, p, nil
}

// Follow reports malformed pins individually and preserves them verbatim
// when applying a valid sibling. All other writers require object rows.
func decodeRows(raw []byte) (map[string]json.RawMessage, packages, error) {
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
		if err != nil || !ok || strings.ContainsRune(key, 0) || d.Decode(&row) != nil {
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

func (p *packages) put(key string, value any) error {
	row, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if _, ok := p.rows[key]; !ok {
		p.order = append(p.order, key)
	}
	p.rows[key] = row
	return nil
}

// Remove old, noncanonical keys by exact name first.
func (p *packages) remove(name string) string {
	key := name
	if p.rows[key] == nil {
		key = runcli.BlockName(name)
	}
	delete(p.rows, key)
	return key
}

func (p *packages) set(key, added string) error {
	return p.put(key, struct {
		Added string `json:"added"`
	}{added})
}

// Edit holds a complete proposed store. The caller publishes it only
// after checking the operation and the corresponding result.
type Edit struct {
	Document map[string]json.RawMessage
	Key      string
	Count    int
	Skipped  []string
}

// ErrBlockName means the operand is neither an exact removal key nor a valid name.
var ErrBlockName = errors.New("invalid blocklist package name")

func PrepareBlock(raw []byte, op, name, today string, input []byte) (Edit, error) {
	doc, p, err := decode(raw)
	if err != nil {
		return Edit{}, err
	}
	var edit Edit
	switch op {
	case "remove":
		edit.Key = p.remove(name)
		if edit.Key == "" {
			return Edit{}, ErrBlockName
		}
	case "add":
		edit.Key = runcli.BlockName(name)
		if edit.Key == "" {
			return Edit{}, ErrBlockName
		}
		if err := p.set(edit.Key, today); err != nil {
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
