package trie

import (
	"bytes"
	"fmt"
	"io"
	"path/filepath"

	"github.com/blacktop/go-macho/types"
)

type Node struct {
	Offset uint64
	Data   []byte
}

type TrieExport struct {
	Name         string
	ReExport     string
	Flags        types.ExportFlag
	Other        uint64
	Address      uint64
	FoundInDylib string
}

func (e TrieExport) Type() string {
	if e.Flags.ReExport() {
		if len(e.ReExport) == 0 {
			return fmt.Sprintf("from %s", filepath.Base(e.FoundInDylib))
		} else {
			return fmt.Sprintf("%s re-exported from %s", e.ReExport, filepath.Base(e.FoundInDylib))
		}
	} else if e.Flags.StubAndResolver() {
		return fmt.Sprintf("resolver=%#8x", e.Other)
	}
	return e.Flags.String()
}

func (e TrieExport) String() string {
	return fmt.Sprintf("%#09x:\t(%s)\t%s", e.Address, e.Type(), e.Name)
}

// ReadUleb128 reads an unsigned LEB128 value. It is an error if the value does
// not fit in 64 bits; padding with zero bits is not.
func ReadUleb128(r *bytes.Reader) (uint64, error) {
	var result uint64
	var shift uint64

	for {
		b, err := r.ReadByte()
		if err == io.EOF {
			return 0, err
		}
		if err != nil {
			return 0, fmt.Errorf("could not parse ULEB128 value: %v", err)
		}

		group := uint64(b & 0x7f)
		if group<<shift>>shift != group {
			return 0, fmt.Errorf("ULEB128 value overflows 64 bits")
		}
		result |= group << shift

		// If high order bit is 1.
		if (b & 0x80) == 0 {
			break
		}

		shift += 7
	}

	return result, nil
}

func ReadSleb128(r *bytes.Reader) (int64, error) {
	var result int64
	var shift uint64

	for {
		b, err := r.ReadByte()
		if err == io.EOF {
			return 0, err
		}
		if err != nil {
			return 0, fmt.Errorf("could not parse SLEB128 value: %v", err)
		}

		result |= int64((int64(b) & 0x7f) << shift)
		shift += 7

		// If high order bit is 1.
		if (b & 0x80) == 0 {
			if (shift < 64) && ((b & 0x40) > 0) {
				result |= -(1 << shift)
			}

			break
		}
	}

	return result, nil
}

func ReadUleb128FromBuffer(buf *bytes.Buffer) (uint64, int, error) {

	var (
		result uint64
		shift  uint64
		length int
	)

	if buf.Len() == 0 {
		return 0, 0, nil
	}

	for {
		b, err := buf.ReadByte()
		if err != nil {
			return 0, 0, fmt.Errorf("could not parse ULEB128 value: %v", err)
		}
		length++

		result |= uint64((uint(b) & 0x7f) << shift)

		// If high order bit is 1.
		if (b & 0x80) == 0 {
			break
		}

		shift += 7
	}

	return result, length, nil
}

// EncodeUleb128 encodes input to the Unsigned Little Endian Base 128 format
func EncodeUleb128(out io.ByteWriter, x uint64) {
	for {
		b := byte(x & 0x7f)
		x = x >> 7
		if x != 0 {
			b = b | 0x80
		}
		out.WriteByte(b)
		if x == 0 {
			break
		}
	}
}

// EncodeSleb128 encodes input to the Signed Little Endian Base 128 format
func EncodeSleb128(out io.ByteWriter, x int64) {
	for {
		b := byte(x & 0x7f)
		x >>= 7

		signb := b & 0x40

		last := false
		if (x == 0 && signb == 0) || (x == -1 && signb != 0) {
			last = true
		} else {
			b = b | 0x80
		}
		out.WriteByte(b)

		if last {
			break
		}
	}
}

func ReadExport(r *bytes.Reader, symbol string, loadAddress uint64) (*TrieExport, error) {
	var symFlagInt, symValueInt, symOtherInt uint64
	var reExportSymBytes []byte
	var reExportSymName string

	symFlagInt, err := ReadUleb128(r)
	if err != nil {
		return nil, fmt.Errorf("could not parse ULEB128 symbol flag value: %v", err)
	}

	flags := types.ExportFlag(symFlagInt)

	if flags.ReExport() {
		symOtherInt, err = ReadUleb128(r)
		if err != nil {
			return nil, fmt.Errorf("could not parse ULEB128 symbol other reexport value: %v", err)
		}

		for {
			s, err := r.ReadByte()
			if err != nil {
				return nil, fmt.Errorf("could not parse reexport import name: %v", err)
			}
			if s == '\x00' {
				break
			}
			reExportSymBytes = append(reExportSymBytes, s)
		}

	} else {
		if flags.StubAndResolver() {
			// Stub-and-resolver terminals store the resolver before the address.
			symOtherInt, err = ReadUleb128(r)
			if err != nil {
				return nil, fmt.Errorf("could not parse ULEB128 symbol other stub-n-resolver value: %v", err)
			}
			symOtherInt += loadAddress
		}
		symValueInt, err = ReadUleb128(r)
		if err != nil {
			return nil, fmt.Errorf("could not parse ULEB128 symbol value: %v", err)
		}
		if flags.Regular() || flags.ThreadLocal() {
			symValueInt += loadAddress
		}
	}

	if len(reExportSymBytes) > 0 {
		reExportSymName = string(reExportSymBytes)
	}

	return &TrieExport{
		Name:     symbol,
		ReExport: reExportSymName,
		Flags:    flags,
		Other:    symOtherInt,
		Address:  symValueInt,
	}, nil
}

func ParseTrieExports(r *bytes.Reader, loadAddress uint64) ([]TrieExport, error) {
	var exports []TrieExport

	nodes, err := ParseTrie(r)
	if err != nil {
		return nil, fmt.Errorf("could not parse trie: %v", err)
	}

	for _, node := range nodes {
		if _, err := r.Seek(int64(node.Offset), io.SeekStart); err != nil {
			return nil, fmt.Errorf("could not seek to trie node: %v", err)
		}
		export, err := ReadExport(r, string(node.Data), loadAddress)
		if err != nil {
			return nil, fmt.Errorf("could not read trie export metadata: %v", err)
		}
		exports = append(exports, *export)
	}

	return exports, nil
}

// ParseTrie returns the terminal nodes of the export trie in r, a node's own
// terminal before its children's. A node reached twice (a cycle or a shared
// node) or a child offset outside the trie is an error.
func ParseTrie(r *bytes.Reader) ([]Node, error) {
	p := trieParser{
		r:       r,
		visited: make([]uint64, (r.Size()+63)/64),
		name:    make([]byte, 0, 32768),
	}
	if err := p.enter(0); err != nil {
		return nil, err
	}
	for len(p.stack) > 0 {
		top := &p.stack[len(p.stack)-1]
		if top.children == 0 {
			p.stack = p.stack[:len(p.stack)-1]
			continue
		}
		child, err := p.nextEdge(top)
		if err != nil {
			return nil, err
		}
		if err := p.enter(child); err != nil {
			return nil, err
		}
	}
	return p.output, nil
}

// trieParser walks a trie depth first with an explicit stack, so that the
// depth of the input cannot exhaust the goroutine stack.
type trieParser struct {
	r       *bytes.Reader
	visited []uint64 // bitset of node offsets
	name    []byte   // edge labels from the root to the current node
	stack   []trieFrame
	output  []Node
}

// trieFrame is a node whose edges are still being read.
type trieFrame struct {
	next     int64 // offset of the next unread edge
	children byte  // number of unread edges
	nameLen  int   // length of the node's own name
}

// enter records the node at offset, named by p.name, and pushes its edges.
func (p *trieParser) enter(offset uint64) error {
	terminal, children, err := readTerminalBounds(p.r, offset)
	if err != nil {
		return err
	}
	word, bit := &p.visited[offset/64], uint64(1)<<(offset%64)
	if *word&bit != 0 {
		return fmt.Errorf("trie node at offset %#x is reached more than once", offset)
	}
	*word |= bit

	if children != terminal {
		p.output = append(p.output, Node{
			Offset: terminal,
			Data:   append([]byte{}, p.name...),
		})
	}

	p.r.Seek(int64(children), io.SeekStart)
	count, err := p.r.ReadByte()
	if err != nil {
		return fmt.Errorf("could not read child count of trie node at offset %#x: %v", offset, err)
	}
	p.stack = append(p.stack, trieFrame{
		next: int64(children) + 1, children: count, nameLen: len(p.name),
	})
	return nil
}

// nextEdge appends the label of the frame's next edge to the frame's name and
// returns the offset of the edge's child.
func (p *trieParser) nextEdge(frame *trieFrame) (uint64, error) {
	p.r.Seek(frame.next, io.SeekStart)
	p.name = p.name[:frame.nameLen]
	for {
		c, err := p.r.ReadByte()
		if err != nil {
			return 0, fmt.Errorf("could not read trie edge at offset %#x: %v", frame.next, err)
		}
		if c == '\x00' {
			break
		}
		p.name = append(p.name, c)
	}
	child, err := ReadUleb128(p.r)
	if err != nil {
		return 0, fmt.Errorf("could not parse ULEB128 childNodeOffset value: %v", err)
	}
	frame.next = p.r.Size() - int64(p.r.Len())
	frame.children--
	return child, nil
}

// readTerminalBounds reads the terminal size of the node at offset, leaving r at
// the node's terminal payload. It returns where that payload starts, and where
// it ends and the child count follows: the same place if there is no payload.
func readTerminalBounds(r *bytes.Reader, offset uint64) (start, end uint64, err error) {
	size := uint64(r.Size())
	if offset >= size {
		return 0, 0, fmt.Errorf("trie node offset %#x is outside the %#x-byte trie", offset, size)
	}
	r.Seek(int64(offset), io.SeekStart)
	terminalSize, err := ReadUleb128(r)
	if err != nil {
		return 0, 0, fmt.Errorf("could not parse ULEB128 terminalSize value: %v", err)
	}
	if terminalSize > uint64(r.Len()) {
		return 0, 0, fmt.Errorf(
			"terminal size %#x of trie node at offset %#x exceeds the %#x-byte trie",
			terminalSize, offset, size)
	}
	start = size - uint64(r.Len())
	return start, start + terminalSize, nil
}

// WalkTrie finds symbol in the trie in r, leaving r at its export payload and
// returning the payload's offset. A lookup that reaches a node twice is an error.
func WalkTrie(r *bytes.Reader, symbol string) (uint64, error) {
	var offset uint64
	rest := symbol
	visited := make(map[uint64]struct{})

	for {
		if _, ok := visited[offset]; ok {
			return offset, fmt.Errorf("trie node at offset %#x is reached more than once", offset)
		}
		visited[offset] = struct{}{}

		terminal, children, err := readTerminalBounds(r, offset)
		if err != nil {
			return 0, err
		}
		if rest == "" && children != terminal {
			return terminal, nil
		}

		r.Seek(int64(children), io.SeekStart)
		child, label, matched, err := findTrieEdge(r, rest)
		if err != nil {
			return 0, err
		}
		if !matched {
			return offset, fmt.Errorf("symbol not in trie")
		}
		offset, rest = child, rest[label:]
	}
}

// findTrieEdge reads a node's edges from its child count at r and returns the
// child offset and label length of the first edge whose label starts name, if
// any edge matches.
func findTrieEdge(
	r *bytes.Reader, name string,
) (child uint64, label int, matched bool, err error) {
	count, err := r.ReadByte()
	if err != nil {
		return 0, 0, false, nil // a node cut off before its child count has no edges
	}
	for ; count > 0; count-- {
		label, matches, err := matchTrieLabel(r, name)
		if err != nil {
			return 0, 0, false, err
		}
		child, err := ReadUleb128(r)
		if err != nil {
			return 0, 0, false, fmt.Errorf("failed to read ULEB128 nodeOffset value: %v", err)
		}
		if matches {
			return child, label, true, nil
		}
	}
	return 0, 0, false, nil
}

// matchTrieLabel reads an edge label and reports its length and whether name
// starts with it.
func matchTrieLabel(r *bytes.Reader, name string) (length int, matches bool, err error) {
	matches = true
	for {
		c, err := r.ReadByte()
		if err != nil {
			return 0, false, fmt.Errorf("could not read trie character: %v", err)
		}
		if c == '\x00' {
			return length, matches, nil
		}
		matches = matches && length < len(name) && name[length] == c
		length++
	}
}
