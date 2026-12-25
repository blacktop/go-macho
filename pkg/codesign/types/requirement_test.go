package types

import (
	"bytes"
	"encoding/binary"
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
