package types

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"runtime/debug"
	"strings"
	"testing"
)

func TestGetMatch(t *testing.T) {
	for _, tc := range []struct {
		op   matchOp
		want string
	}{
		{matchExists, ` /* exists */`},
		{matchEqual, ` = "1.2"`},
		{matchContains, ` ~ 1.2`},
		{matchBeginsWith, ` = 1.2*`},
		{matchEndsWith, ` = *1.2`},
		{matchLessThan, ` < 1.2`},
		{matchGreaterThan, ` > 1.2`},
		{matchLessEqual, ` <= 1.2`},
		{matchGreaterEqual, ` >= 1.2`},
	} {
		data := binary.BigEndian.AppendUint32(nil, uint32(tc.op))
		data = binary.BigEndian.AppendUint32(data, 3)
		data = append(data, "1.2\x00"...)
		got, err := getMatch(bytes.NewReader(data))
		if err != nil || got != tc.want {
			t.Errorf("opcode %d = %q, %v, want %q", uint32(tc.op), got, err, tc.want)
		}
	}

	unknown := binary.BigEndian.AppendUint32(nil, uint32(matchGreaterEqual)+1)
	if got, err := getMatch(bytes.NewReader(unknown)); err == nil {
		t.Errorf("unknown opcode = %q", got)
	}
}

// testRequirementSet returns a set that holds one requirement with the given words.
func testRequirementSet(expression []uint32) (RequirementsBlob, []byte) {
	const headerSize, entrySize = 12, 8
	words := []uint32{
		uint32(DesignatedRequirementType), headerSize + entrySize,
		uint32(MAGIC_REQUIREMENT), uint32(headerSize + 4*len(expression)), 1,
	}
	var payload []byte
	for _, word := range append(words, expression...) {
		payload = binary.BigEndian.AppendUint32(payload, word)
	}
	return RequirementsBlob{
		Magic: MAGIC_REQUIREMENTS, Length: uint32(headerSize + len(payload)), Data: 1,
	}, payload
}

func parseTestRequirement(t *testing.T, expression []uint32) string {
	t.Helper()
	reqs, err := ParseRequirementSet(testRequirementSet(expression))
	if err != nil || len(reqs) != 1 {
		t.Fatalf("%d requirements, err = %v", len(reqs), err)
	}
	return reqs[0].Detail
}

func operations(ops ...exprOp) []uint32 {
	words := make([]uint32, len(ops))
	for i, op := range ops {
		words[i] = uint32(op)
	}
	return words
}

func TestRequirementOperators(t *testing.T) {
	const f, a = opFalse, opTrue
	for want, expression := range map[string][]uint32{
		"! always":                    operations(opNot, a),
		"never and always":            operations(opAnd, f, a),
		"never or always":             operations(opOr, f, a),
		"! (never and always)":        operations(opNot, opAnd, f, a),
		"! (never or always)":         operations(opNot, opOr, f, a),
		"(never or always) and never": operations(opAnd, opOr, f, a, f),
		"never and (always or never)": operations(opAnd, f, opOr, a, f),
		"never and always or ! never": operations(opOr, opAnd, f, a, opNot, f),
		"never and always and never":  operations(opAnd, opAnd, f, a, f),
		"always or never or always":   operations(opOr, a, opOr, f, a),
		"always never":                operations(a, f),
		"identifier \"id\" and ! never": append(operations(opAnd, opIdent), 2, 'i'<<24|'d'<<16,
			uint32(opNot), uint32(opFalse)),
	} {
		if got := parseTestRequirement(t, expression); got != want {
			t.Errorf("requirement = %q, want %q", got, want)
		}
	}
}

// Each level of nesting takes only 4 bytes, so evaluating it must not recurse.
func TestDeeplyNestedRequirement(t *testing.T) {
	const depth = 1 << 20
	nested := func(op exprOp) []uint32 {
		words := make([]uint32, depth, 2*depth+1)
		for i := range words {
			words[i] = uint32(op)
		}
		return words
	}
	operands := make([]uint32, depth+1) // all never
	for _, tc := range []struct {
		name       string
		expression []uint32
		want       string
	}{
		{"not", append(nested(opNot), uint32(opFalse)), strings.Repeat("! ", depth) + "never"},
		{"and", append(nested(opAnd), operands...), "never" + strings.Repeat(" and never", depth)},
		{"or", append(nested(opOr), operands...), "never" + strings.Repeat(" or never", depth)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer debug.SetMaxStack(debug.SetMaxStack(1 << 20))
			if got := parseTestRequirement(t, tc.expression); got != tc.want {
				t.Errorf("requirement has %d bytes, want %d", len(got), len(tc.want))
			}

			_, err := ParseRequirementSet(testRequirementSet(tc.expression[:depth]))
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("without operands: err = %v, want %v", err, io.ErrUnexpectedEOF)
			}
		})
	}
}

func TestParseRequirementSetSharedBlob(t *testing.T) {
	hdr, payload := testRequirementSet(operations(opAnd, opTrue, opTrue, opTrue, opTrue, opTrue))
	for _, tc := range []struct {
		entries uint32
		want    string
	}{
		{2, ""},
		{4, "requirement blobs overlap: the first 3 have 72 bytes of expressions " +
			"but the set has 68"},
	} {
		// Every entry has the offset of the one blob, which more entries move.
		var set []byte
		for i := uint32(0); i < tc.entries; i++ {
			set = binary.BigEndian.AppendUint32(set, uint32(DesignatedRequirementType))
			set = binary.BigEndian.AppendUint32(set, 12+8*tc.entries)
		}
		set = append(set, payload[8:]...)
		hdr.Data, hdr.Length = tc.entries, uint32(12+len(set))
		_, err := ParseRequirementSet(hdr, set)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || err.Error() != tc.want) {
			t.Errorf("%d entries: err = %v, want %q", tc.entries, err, tc.want)
		}
	}
}
