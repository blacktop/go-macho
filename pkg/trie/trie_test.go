package trie

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
)

// trieNode is a node of a synthetic export trie: an optional regular export
// at address and edges to children, in serialization order.
type trieNode struct {
	exported bool
	address  uint64
	edges    []trieEdge
}

type trieEdge struct {
	label string
	child *trieNode
}

// wantNode is a terminal node's name and the offset of its export payload.
type wantNode struct {
	name   string
	offset uint64
}

// encodeTrie lays the nodes out in pre-order and returns the trie bytes plus
// the terminal nodes in pre-order, the order ParseTrie must report them.
// Child offsets are one-byte ULEB128s.
func encodeTrie(t *testing.T, root *trieNode) ([]byte, []wantNode) {
	t.Helper()
	data, want := encodeTrieOffsets(root, 1)
	if data == nil {
		t.Fatal("synthetic trie needs multi-byte child offsets")
	}
	return data, want
}

// encodeTrieOffsets encodes child offsets as width-byte ULEB128s (1 or 4,
// padded with continuation bits). It returns nil if an offset doesn't fit.
func encodeTrieOffsets(root *trieNode, width int) ([]byte, []wantNode) {
	payload := func(n *trieNode) []byte {
		if !n.exported {
			return nil
		}
		return binary.AppendUvarint([]byte{0}, n.address) // regular flags, address
	}
	var order []*trieNode
	var names []string
	var walk func(n *trieNode, name string)
	walk = func(n *trieNode, name string) {
		order = append(order, n)
		names = append(names, name)
		for _, e := range n.edges {
			walk(e.child, name+e.label)
		}
	}
	walk(root, "")

	offsets := map[*trieNode]int{}
	next := 0
	for _, n := range order {
		offsets[n] = next
		p := payload(n)
		next += len(binary.AppendUvarint(nil, uint64(len(p)))) + len(p) + 1
		for _, e := range n.edges {
			next += len(e.label) + 1 + width // NUL + child offset
		}
	}
	if next >= 1<<(7*width) {
		return nil, nil
	}

	var data []byte
	var want []wantNode
	for i, n := range order {
		p := payload(n)
		data = binary.AppendUvarint(data, uint64(len(p)))
		if n.exported {
			want = append(want, wantNode{names[i], uint64(len(data))})
		}
		data = append(data, p...)
		data = append(data, byte(len(n.edges)))
		for _, e := range n.edges {
			data = append(data, e.label...)
			data = append(data, 0)
			off := offsets[e.child]
			for b := 0; b < width; b++ {
				v := byte(off>>(7*b)) & 0x7f
				if b < width-1 {
					v |= 0x80
				}
				data = append(data, v)
			}
		}
	}
	return data, want
}

func exportAt(addr uint64, edges ...trieEdge) *trieNode {
	return &trieNode{exported: true, address: addr, edges: edges}
}

func branch(edges ...trieEdge) *trieNode { return &trieNode{edges: edges} }

func TestParseTrieReportsTerminalsInOrder(t *testing.T) {
	for _, tc := range []struct {
		name string
		root *trieNode
	}{
		{"empty", branch()},
		{"exported root", exportAt(0x1)},
		{"terminal with children and sibling order", branch(
			trieEdge{"_a", exportAt(0x10, trieEdge{"b", exportAt(0x20)})},
			trieEdge{"_c", branch(
				trieEdge{"x", exportAt(0x30)},
				trieEdge{"y", exportAt(0x40, trieEdge{"z", exportAt(0x50)})},
			)},
		)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, want := encodeTrie(t, tc.root)
			nodes, err := ParseTrie(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			if len(nodes) != len(want) {
				t.Fatalf("ParseTrie returned %d nodes, want %d", len(nodes), len(want))
			}
			for i, n := range nodes {
				if string(n.Data) != want[i].name || n.Offset != want[i].offset {
					t.Errorf("node %d = %q at %#x, want %q at %#x", i, n.Data, n.Offset, want[i].name, want[i].offset)
				}
			}
		})
	}
}

func TestParseTrieExports(t *testing.T) {
	root := branch(
		trieEdge{"_a", exportAt(0x10, trieEdge{"b", exportAt(0x20)})},
		trieEdge{"_c", exportAt(0x30)},
	)
	data, _ := encodeTrie(t, root)
	exports, err := ParseTrieExports(bytes.NewReader(data), 0x1000)
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		name string
		addr uint64
	}{{"_a", 0x1010}, {"_ab", 0x1020}, {"_c", 0x1030}}
	if len(exports) != len(want) {
		t.Fatalf("ParseTrieExports returned %d exports, want %d", len(exports), len(want))
	}
	for i, e := range exports {
		if e.Name != want[i].name || e.Address != want[i].addr {
			t.Errorf("export %d = %s at %#x, want %s at %#x", i, e.Name, e.Address, want[i].name, want[i].addr)
		}
	}
}

func TestParseTrieReportsTruncatedChild(t *testing.T) {
	data, _ := encodeTrie(t, branch(trieEdge{"_a", branch(trieEdge{"b", exportAt(0x20)})}))
	nodes, err := ParseTrie(bytes.NewReader(data[:len(data)-2]))
	if err == nil {
		t.Fatalf("truncated trie parsed into %d nodes", len(nodes))
	}
	if nodes != nil {
		t.Errorf("failed parse returned %d nodes, want none", len(nodes))
	}
	if !strings.Contains(err.Error(), "trie node at offset 0xb") {
		t.Errorf("error %q does not name the failing child", err)
	}
}

// radixTrie builds a compressed trie over sorted, unique names, exporting each
// at its index.
func radixTrie(names []string, next *uint64) *trieNode {
	n := &trieNode{}
	i := 0
	if len(names) > 0 && names[0] == "" {
		n.exported, n.address = true, *next
		*next++
		i = 1
	}
	for i < len(names) {
		j := i + 1
		for j < len(names) && names[j][0] == names[i][0] {
			j++
		}
		group := names[i:j]
		prefix := group[0]
		for _, name := range group[1:] {
			for !strings.HasPrefix(name, prefix) {
				prefix = prefix[:len(prefix)-1]
			}
		}
		rest := make([]string, len(group))
		for k, name := range group {
			rest[k] = name[len(prefix):]
		}
		n.edges = append(n.edges, trieEdge{prefix, radixTrie(rest, next)})
		i = j
	}
	return n
}

func BenchmarkParseTrie(b *testing.B) {
	prefixes := []string{"_NS", "_UI", "_CF", "_OBJC_CLASS_$_", "_OBJC_METACLASS_$_", "_$s10Foundation", "_kCF", "_os_log"}
	var names []string
	for i := 0; i < 20000; i++ {
		names = append(names, fmt.Sprintf("%sWidget%d_%s%d", prefixes[i%len(prefixes)], i%700, strings.Repeat("x", i%5), i))
	}
	sort.Strings(names)
	var next uint64
	data, want := encodeTrieOffsets(radixTrie(names, &next), 4)
	if data == nil || len(want) != len(names) {
		b.Fatal("could not encode the benchmark trie")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ParseTrie(bytes.NewReader(data)); err != nil {
			b.Fatal(err)
		}
	}
}

func TestReadExportFlagBits(t *testing.T) {
	for _, tc := range []struct {
		name           string
		payload        []byte
		reexport       string
		address, other uint64
	}{
		{"re-export", []byte{0x08, 0x81, 0x01, '_', 'i', 'm', 'p', 0}, "_imp", 0, 129},
		{"weak re-export", []byte{0x0c, 0x81, 0x01, '_', 'i', 'm', 'p', 0}, "_imp", 0, 129},
		{"weak re-export same name", []byte{0x0c, 2, 0}, "", 0, 2},
		{"resolver", []byte{0x10, 0x80, 0x02, 0x80, 0x04}, "", 0x1200, 0x1100},
		{"weak resolver", []byte{0x14, 0x80, 0x02, 0x80, 0x04}, "", 0x1200, 0x1100},
		{"regular", []byte{0x00, 0x80, 0x02}, "", 0x1100, 0},
		{"thread-local", []byte{0x01, 0x80, 0x02}, "", 0x1100, 0},
		{"absolute", []byte{0x02, 0x80, 0x02}, "", 0x100, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A terminal root followed by its zero child count.
			data := append([]byte{byte(len(tc.payload))}, tc.payload...)
			data = append(data, 0)
			nodes, err := ParseTrie(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			if len(nodes) != 1 {
				t.Fatalf("got %d terminal nodes, want 1", len(nodes))
			}
			start := nodes[0].Offset
			// Bound the reader to the payload: consuming the child count is a bug.
			r := bytes.NewReader(data[start : start+uint64(len(tc.payload))])
			e, err := ReadExport(r, "_export", 0x1000)
			if err != nil {
				t.Fatal(err)
			}
			if e.Name != "_export" || e.ReExport != tc.reexport || e.Other != tc.other || e.Address != tc.address || byte(e.Flags) != tc.payload[0] {
				t.Errorf("ReadExport = %+v, want name=_export reexport=%q address=%#x other=%#x flags=%#x", e, tc.reexport, tc.address, tc.other, tc.payload[0])
			}
			if r.Len() != 0 {
				t.Errorf("%d payload bytes left unread", r.Len())
			}
		})
	}
}

func TestReadExportOSAtomicDequeueResolver(t *testing.T) {
	// libsystem_platform terminal: flags=0x10, resolver=0x94ac, address=0x1290.
	// dyld_info reports address 0x1290 with dynamic-resolver 0x94ac.
	r := bytes.NewReader([]byte{0x10, 0xac, 0xa9, 0x02, 0x90, 0x25})
	e, err := ReadExport(r, "_OSAtomicDequeue", 0x185525000)
	if err != nil {
		t.Fatal(err)
	}
	if e.Address != 0x185526290 || e.Other != 0x18552e4ac {
		t.Errorf("address=%#x resolver=%#x, want address=0x185526290 resolver=0x18552e4ac", e.Address, e.Other)
	}
	if r.Len() != 0 {
		t.Errorf("%d payload bytes left unread", r.Len())
	}
}

func TestReadExportTruncatedFlagPayload(t *testing.T) {
	for _, payload := range [][]byte{
		{0x0c},              // missing ordinal
		{0x0c, 1, '_', 'i'}, // unterminated import name
		{0x14},              // missing resolver offset
		{0x14, 0x01},        // missing address offset
	} {
		if _, err := ReadExport(bytes.NewReader(payload), "_export", 0); err == nil {
			t.Errorf("ReadExport(%x) succeeded, want truncation error", payload)
		}
	}
}

// trieNodeAt encodes a node without a terminal whose edges all have one-byte
// child offsets.
func trieNodeAt(edges ...any) []byte {
	data := []byte{0, byte(len(edges) / 2)}
	for i := 0; i < len(edges); i += 2 {
		data = append(append(data, edges[i].(string)...), 0, byte(edges[i+1].(int)))
	}
	return data
}

func TestParseTrieRejectsMalformedGraph(t *testing.T) {
	var ladder []byte // each node has two edges to the next: 2^40 paths
	for i := 1; i <= 40; i++ {
		// Child offsets need two bytes past 0x7f, so encode them all that way.
		next := i * 10
		off := []byte{byte(next)&0x7f | 0x80, byte(next >> 7)}
		ladder = append(ladder, 0, 2, 'a', 0, off[0], off[1], 'b', 0, off[0], off[1])
	}
	ladder = append(ladder, 0, 0)

	for _, tc := range []struct {
		name string
		data []byte
		want string
	}{
		{"self loop", []byte{0x00, 0x01, 0x61, 0x00, 0x00}, "offset 0x0 is reached more than once"},
		{"longer cycle", append(trieNodeAt("a", 5), trieNodeAt("b", 5)...), "offset 0x5 is reached"},
		{"shared nodes", ladder, "is reached more than once"},
		{"child outside trie", trieNodeAt("a", 0x40), "offset 0x40 is outside the 0x5-byte trie"},
		{"terminal outside trie", []byte{0x7f, 0, 0}, "terminal size 0x7f"},
		{"empty", nil, "outside the 0x0-byte trie"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nodes, err := ParseTrie(bytes.NewReader(tc.data))
			if err == nil || !strings.Contains(err.Error(), tc.want) || nodes != nil {
				t.Fatalf("nodes = %d, err = %v, want %q", len(nodes), err, tc.want)
			}
		})
	}
}

func TestWalkTrie(t *testing.T) {
	data, want := encodeTrie(t, branch(
		trieEdge{"_a", exportAt(0x10, trieEdge{"b", exportAt(0x20)})},
		trieEdge{"_c", branch(trieEdge{"x", exportAt(0x30)}, trieEdge{"yz", exportAt(0x40)})},
	))
	for _, node := range want {
		r := bytes.NewReader(data)
		offset, err := WalkTrie(r, node.name)
		if err != nil || offset != node.offset {
			t.Errorf("WalkTrie(%q) = %#x, %v, want %#x", node.name, offset, err, node.offset)
		}
		if pos := r.Size() - int64(r.Len()); uint64(pos) != node.offset {
			t.Errorf("WalkTrie(%q) left the reader at %#x, want %#x", node.name, pos, node.offset)
		}
	}
	for _, name := range []string{"", "_", "_b", "_c", "_cy", "_abc"} {
		if _, err := WalkTrie(bytes.NewReader(data), name); err == nil ||
			err.Error() != "symbol not in trie" {
			t.Errorf("WalkTrie(%q) error = %v", name, err)
		}
	}
}

func TestWalkTrieRejectsMalformedGraph(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
		want string
	}{
		{"empty-edge self loop", append(trieNodeAt("a", 5), trieNodeAt("", 5)...),
			"offset 0x5 is reached more than once"},
		{"child outside trie", trieNodeAt("a", 0x40), "offset 0x40 is outside"},
		{"truncated edge", []byte{0, 1, 'a'}, "could not read trie character"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := WalkTrie(bytes.NewReader(tc.data), "ab")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestWalkTrieRejectsCycleThroughTerminal(t *testing.T) {
	// The node at 5 is an export whose edge "b" leads back to itself.
	terminalLoop := []byte{0x00, 0x01, 0x61, 0x00, 0x05, 0x02, 0x00, 0x01, 0x01, 0x62, 0x00, 0x05}
	rootLoop := append(trieNodeAt("a", 5), trieNodeAt("b", 0)...)
	for _, tc := range []struct {
		name, symbol string
		data         []byte
		offset       uint64
		want         string // the error, or empty for an export at offset
	}{
		{"before the loop", "a", terminalLoop, 6, ""},
		{"once around", "ab", terminalLoop, 5, "offset 0x5 is reached more than once"},
		{"twice around", "abb", terminalLoop, 5, "offset 0x5 is reached more than once"},
		{"root", "ab", rootLoop, 0, "offset 0x0 is reached more than once"},
		{"root, more to match", "aba", rootLoop, 0, "offset 0x0 is reached more than once"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			offset, err := WalkTrie(bytes.NewReader(tc.data), tc.symbol)
			if offset != tc.offset || (err == nil) != (tc.want == "") ||
				err != nil && !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("offset = %#x, err = %v, want %#x, %q", offset, err, tc.offset, tc.want)
			}
		})
	}
}

// longTerminalTrie has the re-export "_a", whose terminal takes the given size,
// and its child "_ab", a regular export of address 0x10.
func longTerminalTrie(t *testing.T, size int) (data []byte, importName string) {
	t.Helper()
	importName = strings.Repeat("n", size-3) // after the flags and the ordinal
	data = []byte{0, 1, '_', 'a', 0, 6}
	data = binary.AppendUvarint(data, uint64(size))
	data = append(append(data, 0x08, 1), importName...)
	data = append(data, 0, 1, 'b', 0)
	child := len(data) + 2 // the offset itself takes two bytes
	data = append(data, byte(child)|0x80, byte(child>>7))
	return append(data, 2, 0, 0x10, 0), importName
}

func TestTerminalSizeOfSeveralBytes(t *testing.T) {
	for _, size := range []int{127, 128, 300, 16000} { // child offsets have 14 bits
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			data, importName := longTerminalTrie(t, size)
			want := []TrieExport{
				{Name: "_a", ReExport: importName, Flags: 0x08, Other: 1},
				{Name: "_ab", Address: 0x10},
			}
			exports, err := ParseTrieExports(bytes.NewReader(data), 0)
			if err != nil || !slices.Equal(exports, want) {
				t.Fatalf("exports = %v, %v, want %v", exports, err, want)
			}
			for _, export := range want {
				requireWalk(t, data, export)
			}
		})
	}
}

// requireWalk checks that WalkTrie finds the payload of the export want.
func requireWalk(t *testing.T, data []byte, want TrieExport) {
	t.Helper()
	r := bytes.NewReader(data)
	offset, err := WalkTrie(r, want.Name)
	if err != nil || int64(offset) != r.Size()-int64(r.Len()) {
		t.Fatalf("WalkTrie(%q) = %#x, %v with %d bytes left", want.Name, offset, err, r.Len())
	}
	if got, err := ReadExport(r, want.Name, 0); err != nil || *got != want {
		t.Errorf("export = %v, %v, want %v", got, err, want)
	}
}

func TestTerminalSizePastTrie(t *testing.T) {
	// 128 bytes of terminal follow the size, and then nothing for a child count.
	data := append([]byte{0x81, 0x01}, make([]byte, 128)...)
	want := "terminal size 0x81 of trie node at offset 0x0 exceeds the 0x82-byte trie"
	if _, err := ParseTrie(bytes.NewReader(data)); err == nil || err.Error() != want {
		t.Errorf("ParseTrie: err = %v, want %q", err, want)
	}
	if _, err := WalkTrie(bytes.NewReader(data), "a"); err == nil || err.Error() != want {
		t.Errorf("WalkTrie: err = %v, want %q", err, want)
	}
}

func TestReadUleb128Width(t *testing.T) {
	ones := bytes.Repeat([]byte{0xff}, 9) // 63 bits
	for _, tc := range []struct {
		name string
		data []byte
		want uint64
		ok   bool
	}{
		{"largest", append(ones[:9:9], 0x01), 1<<64 - 1, true},
		{"bit 64", append(ones[:9:9], 0x03), 0, false},
		{"bit 64 alone", append(bytes.Repeat([]byte{0x80}, 9), 0x02), 0, false},
		{"bit 70", append(bytes.Repeat([]byte{0x80}, 10), 0x01), 0, false},
		{"zero padding", append([]byte{0x85}, append(bytes.Repeat([]byte{0x80}, 11), 0)...), 5, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ReadUleb128(bytes.NewReader(tc.data))
			if got != tc.want || (err == nil) != tc.ok {
				t.Fatalf("value = %#x, err = %v, want %#x, %t", got, err, tc.want, tc.ok)
			}
		})
	}
}

func TestTerminalSizeOverflow(t *testing.T) {
	// The terminal of "a" takes 2^64+2 bytes, which is 2 in 64 bits.
	data := []byte{0, 1, 'a', 0, 5,
		0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02, 0, 0x10, 0}
	const want = "terminalSize value: ULEB128 value overflows 64 bits"
	exports, err := ParseTrieExports(bytes.NewReader(data), 0)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("ParseTrieExports = %v, %v, want %q", exports, err, want)
	}
	offset, err := WalkTrie(bytes.NewReader(data), "a")
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("WalkTrie = %#x, %v, want %q", offset, err, want)
	}
}
