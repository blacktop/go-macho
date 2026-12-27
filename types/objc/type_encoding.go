package objc

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// References:
// 01. https://clang.llvm.org/docs/LanguageExtensions.html#half-precision-floating-point
// 02. https://clang.llvm.org/docs/LanguageExtensions.html#vectors-and-extended-vectors
// 03. https://developer.apple.com/documentation/objectivec/bool#discussion
// 04. https://developer.apple.com/documentation/xcode/writing-arm64-code-for-apple-platforms#Handle-data-types-and-data-alignment-properly
// 05. https://developer.apple.com/library/archive/documentation/Cocoa/Conceptual/ObjCRuntimeGuide/Articles/ocrtTypeEncodings.html#//apple_ref/doc/uid/TP40008048-CH100-SW1
// 06. https://developer.apple.com/library/archive/documentation/Darwin/Conceptual/64bitPorting/transition/transition.html#//apple_ref/doc/uid/TP40001064-CH207-SW1
// 07. https://gcc.gnu.org/onlinedocs/gcc/Half-Precision.html
// 08. https://gcc.gnu.org/onlinedocs/gcc/Vector-Extensions.html
// 09. https://github.com/apple-oss-distributions/clang/blob/rel/clang-800/src/tools/clang/include/clang/AST/DeclBase.h#L173-L200
// 10. https://github.com/apple-oss-distributions/clang/blob/rel/clang-800/src/tools/clang/include/clang/AST/DeclObjC.h#L698-L727
// 11. https://github.com/apple-oss-distributions/clang/blob/rel/clang-800/src/tools/clang/lib/AST/ASTContext.cpp#L5452-L5518
// 12. https://github.com/apple-oss-distributions/objc4/blob/rel/objc4-906/runtime/runtime.h#L1856-L1900
// 13. https://github.com/apple-oss-distributions/objc4/blob/rel/objc4-838/runtime/hashtable2.h#L251-L294
// 14. https://github.com/gcc-mirror/gcc/blob/releases/gcc-13.2.0/gcc/doc/objc.texi
// 15. https://github.com/gcc-mirror/gcc/blob/releases/gcc-13.2.0/gcc/objc/objc-encoding.cc
// 16. https://github.com/gcc-mirror/gcc/blob/releases/gcc-13.2.0/libobjc/objc/runtime.h#L83-L139

var typeEncoding = map[string]string{
	"":     "",                          // Nothing
	" ":    "_Float16",                  // Half-Precision C Floating-Point (LLVM only)
	"#":    "Class",                     // Objective-C Class
	"%":    "const char * /* NXAtom */", // Objective-C NXAtom (legacy Objective-C runtime only)
	"*":    "char *",                    // C String
	":":    "SEL",                       // Objective-C Selector
	"?":    "void * /* unknown */",      // Unknown (likely a C Function and unlikely an Objective-C Block)
	"@":    "id",                        // Objective-C Pointer
	"@?":   "id /* block */",            // Objective-C Block Pointer
	"B":    "_Bool",                     // C Boolean or Objective-C Boolean (on ARM and PowerPC)
	"C":    "unsigned char",             // Unsigned C Character
	"D":    "long double",               // Extended-Precision C Floating-Point (64 bits on ARM, 80 bits on Intel, and 128 bits on PowerPC)
	"I":    "unsigned int",              // Unsigned C Integer
	"L":    "unsigned int32_t",          // Unsigned C Long Integer (fixed to 32 bits)
	"Q":    "unsigned long long",        // Unsigned C Long-Long Integer
	"S":    "unsigned short",            // Unsigned C Short Integer
	"T":    "unsigned __int128",         // Unsigned C 128-bit Integer
	"^(?)": "void * /* union */",        // C Union Pointer
	"^?":   "void * /* function */",     // C Function Pointer
	"^{?}": "void * /* struct */",       // C Struct Pointer
	"c":    "signed char",               // Signed C Character (fixed signedness) or Objective-C Boolean (on Intel)
	"d":    "double",                    // Double-Precision C Floating-Point
	"f":    "float",                     // Single-Precision C Floating-Point
	"i":    "int",                       // Signed C Integer
	"l":    "int32_t",                   // Signed C Long Integer (fixed to 32 bits)
	"q":    "long long",                 // Signed C Long-Long Integer
	"s":    "short",                     // Signed C Short Integer
	"t":    "__int128",                  // Signed C 128-bit Integer
	"v":    "void",                      // C Void
	// "!": "", // GNU Vector (LLVM Vector is unrepresented)
	// "^": "", // C Pointer
	// "b": "", // C Bit Field
	// "(": "", // C Union Begin
	// ")": "", // C Union End
	// "[": "", // C Array Begin
	// "]": "", // C Array End
	// "{": "", // C Struct Begin
	// "}": "", // C Struct End
}

var swiftBuiltinTypeAlias = map[string]string{
	"Si": "id /* Swift.Int */",
	"Su": "id /* Swift.UInt */",
	"Sb": "BOOL /* Swift.Bool */",
	"SS": "NSString * /* Swift.String */",
	"Sf": "id /* Swift.Float */",
	"Sd": "id /* Swift.Double */",
}

var typeSpecifiers = map[string]string{
	"+": "/* gnu register */", // TODO: review
	"A": "_Atomic",
	"N": "inout",
	"O": "bycopy",
	"R": "byref",
	"V": "oneway",
	"j": "_Complex",
	"n": "in",
	"o": "out",
	"r": "const",
	"|": "/* gc invisible */", // TODO: review
}

const (
	propertyReadOnly  = "R" // property is read-only.
	propertyBycopy    = "C" // property is a copy of the value last assigned
	propertyByref     = "&" // property is a reference to the value last assigned
	propertyDynamic   = "D" // property is dynamic
	propertyGetter    = "G" // followed by getter selector name
	propertySetter    = "S" // followed by setter selector name
	propertyIVar      = "V" // followed by instance variable  name
	propertyType      = "T" // followed by old-style type encoding.
	propertyWeak      = "W" // 'weak' property
	propertyStrong    = "P" // property GC'able
	propertyAtomic    = "A" // property atomic
	propertyNonAtomic = "N" // property non-atomic
	propertyOptional  = "?" // property optional
)

type methodEncodedArg struct {
	DecType   string // decoded argument type
	EncType   string // encoded argument type
	StackSize string // variable stack size
}

type varEncodedType struct {
	Head     string // type specifiers
	Variable string // variable name
	DecType  string // decoded variable type
	EncType  string // encoded variable type
	Tail     string // type output tail
}

// maxTypeNesting is how many brackets inside each other are decoded. Each level
// takes stack and another pass over what is in it, so a 1 MiB encoding that is
// only brackets would otherwise take hours. The deepest of 990,000 encodings in
// the shared caches of builds 22H355, 25E246 and 26D5036l has 29, 1/70 of this.
const maxTypeNesting = 2048

// decodeMethodTypes decodes the method types and returns a return type and the argument types
func decodeMethodTypes(encodedTypes string) (string, []string) {
	return decodeNestedMethodTypes(encodedTypes, 0)
}

// decodeNestedMethodTypes decodes method types that are inside depth brackets.
func decodeNestedMethodTypes(encodedTypes string, depth int) (string, []string) {
	var argTypes []string

	// skip return type
	encArgs := strings.TrimLeft(skipFirstType(encodedTypes), "0123456789")

	for idx, arg := range getNestedArguments(encArgs, depth) {
		switch idx {
		case 0:
			argTypes = append(argTypes, fmt.Sprintf("(%s)self", arg.DecType))
		case 1:
			argTypes = append(argTypes, fmt.Sprintf("(%s)id", arg.DecType))
		default:
			argTypes = append(argTypes, fmt.Sprintf("(%s)", arg.DecType))
		}
	}
	return getNestedReturnType(encodedTypes, depth), argTypes
}

func getLastCapitalizedPart(s string) string {
	start := len(s)
	for i := len(s) - 1; i >= 0; i-- {
		if unicode.IsUpper(rune(s[i])) {
			start = i
		} else if start != len(s) {
			break
		}
	}
	if start == len(s) {
		return s
	}
	return strings.ToLower(s[start:])
}

func isReserved(s string) bool {
	switch s {
	case "alignas", "alignof", "auto", "bool", "break", "case", "char", "const", "constexpr", "continue", "default", "do", "double", "else", "enum", "extern", "false", "float", "for", "goto", "if", "inline", "int", "long", "nullptr", "register", "restrict", "return", "short", "signed", "sizeof", "static", "static_assert", "struct", "switch", "thread_local", "true", "typedef", "typeof", "typeof_unqual", "union", "unsigned", "void", "volatile", "while":
		return true // C Keywords
	case "and", "and_eq", "asm", "atomic_cancel", "atomic_commit", "atomic_noexcept", "bitand", "bitor", "catch", "char8_t", "char16_t", "char32_t", "class", "compl", "concept", "consteval", "constinit", "const_cast", "co_await", "co_return", "co_yield", "decltype", "delete", "dynamic_cast", "explicit", "export", "friend", "mutable", "namespace", "new", "noexcept", "not", "not_eq", "operator", "or", "or_eq", "private", "protected", "public", "reflexpr", "reinterpret_cast", "requires", "static_cast", "synchronized", "template", "this", "throw", "try", "typeid", "typename", "using", "virtual", "wchar_t", "xor", "xor_eq":
		return true // C++ Keywords
	default:
		return false
	}
}

func getMethodWithArgs(method, returnType string, args []string) string {
	if len(args) <= 2 {
		return fmt.Sprintf("(%s)%s;", returnType, method)
	}
	args = args[2:] // skip self and SEL

	parts := strings.Split(method, ":")

	var methodStr strings.Builder
	if len(parts) > 1 { // method has arguments based on SEL having ':'
		for idx, part := range parts {
			argName := getLastCapitalizedPart(part)
			if isReserved(argName) {
				argName = "_" + argName
			}
			if len(part) == 0 || idx >= len(args) {
				break
			}
			methodStr.WriteString(fmt.Sprintf("%s:%s ", part, args[idx]+argName))
		}
		return fmt.Sprintf("(%s)%s;", returnType, strings.TrimSpace(methodStr.String()))
	}
	// method has no arguments based on SEL not having ':'
	return fmt.Sprintf("(%s)%s;", returnType, method)
}

func getPropertyType(attrs string) string {
	if !strings.HasPrefix(attrs, propertyType) {
		return "?"
	}
	attr, _ := splitPropertyType(attrs)
	if !strings.HasPrefix(attr, "@\"") {
		return decodeType(attr) + " "
	}
	typ := strings.Trim(attr, "@\"")
	typ = strings.ReplaceAll(typ, "><", ", ")
	if strings.HasPrefix(typ, "<") {
		return "id " + typ + " "
	}
	return typ + " *"
}

// propertyKeywords are the @property keywords of the attributes without a value.
// The @dynamic directive is not one: it must never appear inside @interface and
// @protocol blocks, only in @implementation blocks.
var propertyKeywords = map[string]string{
	propertyReadOnly:  "readonly",
	propertyNonAtomic: "nonatomic",
	propertyAtomic:    "atomic",
	propertyBycopy:    "copy",
	propertyByref:     "retain",
	propertyWeak:      "weak",
	propertyStrong:    "collectable",
}

func getPropertyAttributeTypes(attrs string) (string, bool) {
	var attrsList []string
	isOptional := false

	// TODO: handle the following cases
	// @property struct YorkshireTeaStruct structDefault;
	//   ==> T{YorkshireTeaStruct="pot"i"lady"c},VstructDefault
	// @property int (*functionPointerDefault)(char *);
	//   ==> T^?,VfunctionPointerDefault
	_, rest := splitPropertyType(attrs)
	for _, attr := range strings.Split(rest, ",") {
		if attr == "" {
			continue
		}
		switch attr[:1] {
		case propertyGetter:
			attrsList = append(attrsList, "getter="+attr[1:])
		case propertySetter:
			attrsList = append(attrsList, "setter="+attr[1:])
		case propertyOptional:
			isOptional = true
		default:
			if keyword, ok := propertyKeywords[attr]; ok {
				attrsList = append(attrsList, keyword)
			}
		}
	}

	if len(attrsList) == 0 {
		return "", isOptional
	}
	return fmt.Sprintf("(%s) ", strings.Join(attrsList, ", ")), isOptional
}

// splitPropertyType splits a property's attributes into its type encoding, which
// can itself contain commas, as in T{pair<A,Get>=ii},N, and the rest. Only the
// type has brackets and quotes, so it ends at the first comma after the last one.
// C++ names can leave the brackets unbalanced, as in T{Less<int, &operator<>=i},N.
func splitPropertyType(attrs string) (typ, rest string) {
	enc, ok := strings.CutPrefix(attrs, propertyType)
	if !ok {
		return "", attrs
	}
	end := strings.LastIndexAny(enc, "]})>\"") + 1
	comma := strings.IndexByte(enc[end:], ',')
	if comma < 0 {
		return enc, ""
	}
	return enc[:end+comma], enc[end+comma:]
}

func getIVarType(ivType string) string {
	if strings.HasPrefix(ivType, "@\"") && len(ivType) > 1 {
		ivType = strings.Trim(ivType, "@\"")
		ivType = strings.ReplaceAll(ivType, "><", ", ")
		if strings.HasPrefix(ivType, "<") {
			return "id " + ivType + " "
		}
		return ivType + " *"
	}
	return decodeType(ivType) + " "
}

func getReturnType(types string) string {
	return getNestedReturnType(types, 0)
}

func getNestedReturnType(types string, depth int) string {
	if len(types) == 0 {
		return ""
	}
	return decodeNestedType(strings.TrimSuffix(types, skipFirstType(types)), depth)
}

func decodeType(encType string) string {
	return decodeNestedType(encType, 0)
}

// decodeNestedType decodes a type encoding that is inside depth brackets. The
// qualifiers and pointers in front of a type can be as many as the encoding is
// long, so they are not decoded recursively.
func decodeNestedType(encType string, depth int) string {
	var qualifiers strings.Builder
	pointers := 0
	vectorPointer := false
	for {
		rest, ok := strings.CutPrefix(encType, "^")
		if !ok {
			spec, size := decodeQualifiers(encType)
			if size == 0 {
				break
			}
			qualifiers.WriteString(spec)
			encType = encType[size:]
			continue
		}
		if isVoidPointer(encType) {
			break
		}
		if strings.HasPrefix(rest, "!") {
			vectorPointer = true
		} else {
			pointers++
		}
		encType = rest
	}

	decType := decodeBaseType(encType, depth)
	if vectorPointer {
		decType = strings.Replace(decType, "x", "*x", 1)
	}
	return qualifiers.String() + decType + strings.Repeat(" *", pointers)
}

// isVoidPointer reports whether the whole encoding is one of the pointers in typeEncoding.
func isVoidPointer(encType string) bool {
	switch encType {
	case "^?", "^{?}", "^(?)":
		return true
	default:
		return false
	}
}

// decodeQualifiers decodes the one or two type specifiers at the start of an
// encoding, and returns how many there are. Two are written in reverse order.
func decodeQualifiers(encType string) (string, int) {
	if encType == "" {
		return "", 0
	}
	spec, ok := typeSpecifiers[encType[:1]]
	if !ok {
		return "", 0
	}
	if len(encType) > 1 { // TODO: can there be more than 2 specifiers?
		if spec2, ok := typeSpecifiers[encType[1:2]]; ok {
			return spec2 + " " + spec + " ", 2
		}
	}
	return spec + " ", 1
}

// decodeBaseType decodes a type encoding without qualifiers and pointers in front.
func decodeBaseType(encType string, depth int) string {
	if typ, ok := typeEncoding[encType]; ok {
		return typ
	}
	if alias, ok := swiftBuiltinTypeAlias[encType]; ok {
		return alias
	}
	if addr, ok := strings.CutPrefix(encType, "@\"SwiftUnresolved_0x"); ok {
		return fmt.Sprintf("id /* Swift metadata 0x%s */", strings.TrimSuffix(addr, "\""))
	}
	if strings.HasPrefix(encType, "@\"") {
		return strings.Trim(encType, "@\"") + " *"
	}
	if strings.HasPrefix(encType, "b") {
		return decodeBitfield(encType)
	}
	if len(encType) > 2 {
		if decType := decodeCompoundType(encType, depth); decType != "" {
			return decType
		}
	}
	return encType
}

// decodeCompoundType decodes a vector, union, array, structure or block
// prototype. It returns an empty string for any other type, and the encoding
// itself when its brackets do not match or are inside too many others.
func decodeCompoundType(encType string, depth int) string {
	switch encType[0] {
	case '!':
		return decodeBracketed(encType, "[]", depth, decodeVector)
	case '(':
		return decodeBracketed(encType, "()", depth, decodeUnion)
	case '[':
		return decodeBracketed(encType, "[]", depth, decodeArray)
	case '{':
		if !strings.Contains(encType, "}") {
			return "?"
		}
		return decodeBracketed(encType, "{}", depth, decodeStructure)
	case '<':
		return decodeBracketed(encType, "<>", depth, decodeBlock)
	default:
		return ""
	}
}

// decodeBracketed decodes what is between the first opening and the last closing bracket.
func decodeBracketed(
	encType, brackets string, depth int, decode func(string, int) string,
) string {
	start := strings.IndexByte(encType, brackets[0])
	end := strings.LastIndexByte(encType, brackets[1])
	if start == -1 || end == -1 || start+1 > end {
		return encType
	}
	if depth >= maxTypeNesting {
		return fmt.Sprintf("%s /* nested in more than %d brackets */", encType, maxTypeNesting)
	}
	return decode(encType[start+1:end], depth+1)
}

func decodeBlock(prototype string, depth int) string {
	ret, args := decodeNestedMethodTypes(prototype, depth)
	return fmt.Sprintf("(%s (^)(%s))", ret, strings.Join(args, " "))
}

func decodeArray(arrayType string, depth int) string {
	typIdx := 0
	for _, c := range arrayType {
		if c < '0' || c > '9' {
			break
		}

		typIdx++
	}

	decType := decodeNestedType(arrayType[typIdx:], depth)
	if !strings.HasSuffix(decType, "*") {
		decType += " "
	}

	return fmt.Sprintf("%sx[%s]", decType, arrayType[:typIdx])
}

func decodeStructure(structure string, depth int) string {
	return decodeStructOrUnion(structure, "struct", depth)
}

func decodeUnion(unionType string, depth int) string {
	return decodeStructOrUnion(unionType, "union", depth)
}

var (
	// type starts at the last group. Matching all of it would take most of the time.
	vectorRegExp = regexp.MustCompile(`(?P<size>\d+),(?P<alignment>\d+)(?P<type>.)`)
)

func decodeVector(vectorType string, depth int) string {
	match := vectorRegExp.FindStringSubmatchIndex(vectorType)
	if match == nil {
		return ""
	}

	vSize := vectorType[match[2]:match[3]]
	vAlignment := vectorType[match[4]:match[5]]

	eType := decodeNestedType(vectorType[match[6]:], depth)
	if !strings.HasSuffix(eType, "*") {
		eType += " "
	}

	return fmt.Sprintf("%sx __attribute__((aligned(%s), vector_size(%s)))", eType, vAlignment, vSize)
}

func decodeBitfield(bitfield string) string {
	span := encodingGetSizeOfArguments(bitfield)
	return formatBitfieldDecl("x", span)
}

const (
	bitfieldWidthUnsignedInt      uint = 32
	bitfieldWidthUnsignedLongLong uint = 64
	bitfieldWidthUnsignedInt128   uint = 128
)

func bitfieldTypeForSpan(span uint) (string, uint) {
	switch {
	case span <= bitfieldWidthUnsignedInt:
		return "unsigned int", span
	case span <= bitfieldWidthUnsignedLongLong:
		return "unsigned long long", span
	case span <= bitfieldWidthUnsignedInt128:
		return "unsigned __int128", span
	default:
		return "unsigned __int128", bitfieldWidthUnsignedInt128
	}
}

func formatBitfieldDecl(name string, span uint) string {
	typ, effectiveSpan := bitfieldTypeForSpan(span)
	decl := fmt.Sprintf("%s %s:%d", typ, name, effectiveSpan)
	if effectiveSpan != span {
		decl += fmt.Sprintf(" /* unsupported bitfield width %d */", span)
	}
	return decl
}

func getFieldName(field string) (string, string) {
	if after, ok := strings.CutPrefix(field, "\""); ok {
		name, rest, ok := strings.Cut(after, "\"")
		if !ok {
			return "", field
		}
		return name, rest
	}
	return "", field
}

var (
	vectorIdentifierRegExp = regexp.MustCompile(`(.+[ *])x( __attribute__.+)`)
)

func decodeStructOrUnion(typ, kind string, depth int) string {
	name, rest, _ := strings.Cut(typ, "=")
	if name == "?" {
		name = ""
	} else {
		name += " "
	}

	if len(rest) == 0 {
		return fmt.Sprintf("%s %s", kind, strings.TrimSpace(name))
	}

	var fields []string
	fieldName, rest := getFieldName(rest)
	field, rest, ok := CutType(rest)

	for ok {
		if fieldName != "" {
			field, rest = returnFieldName(field, rest)
		} else {
			fieldName = fmt.Sprintf("x%d", len(fields))
		}
		fields = append(fields, decodeField(field, fieldName, depth))

		fieldName, rest = getFieldName(rest)
		field, rest, ok = CutType(rest)
	}

	return fmt.Sprintf("%s %s{ %s }", kind, name, strings.Join(fields, " "))
}

// returnFieldName moves the name of the next field, if field ends with it, back
// to rest.
//
// Although technically possible, binaries produced by clang never have a
// mix of named and unnamed fields in the same struct. This assumption is
// necessary to disambiguate {"x0"@"x1"c}.
func returnFieldName(field, rest string) (string, string) {
	if rest == "" || !strings.HasSuffix(field, `"`) || strings.HasPrefix(rest, `"`) {
		return field, rest
	}
	penultQuoteIdx := strings.LastIndex(strings.TrimRight(field, `"`), `"`)
	if penultQuoteIdx == -1 {
		return "id", field + rest
	}
	return field[:penultQuoteIdx], field[penultQuoteIdx:] + rest
}

// decodeField decodes a field of a structure or union into its declaration.
func decodeField(field, name string, depth int) string {
	if strings.HasPrefix(field, "b") {
		return formatBitfieldDecl(name, encodingGetSizeOfArguments(field)) + ";"
	}
	decType := decodeNestedType(field, depth)
	if strings.HasPrefix(field, "[") {
		return strings.TrimSpace(strings.Replace(decType, "x", name, 1)) + ";"
	}
	if strings.HasSuffix(decType, "))") {
		match := vectorIdentifierRegExp.FindStringSubmatchIndex(decType)
		if len(match) == 6 {
			return decType[:match[3]] + name + decType[match[4]:] + ";"
		}
	} else if !strings.HasSuffix(decType, "*") {
		decType += " "
	}
	return decType + name + ";"
}

const (
	typePrefixes = "+ANORVjnor|^" // the keys of typeSpecifiers, and pointers
	digits       = "0123456789"
)

// skipFirstType returns what follows the first type. The width of a bitfield is
// not skipped.
func skipFirstType(typ string) string {
	if base := strings.TrimLeft(typ, typePrefixes); strings.HasPrefix(base, "b") {
		return base[1:]
	}
	return typ[typeEnd(typ):]
}

// typeEnd returns the offset at which the first type ends. A type whose closing
// delimiter is missing ends at most where typ does.
func typeEnd(typ string) int {
	base := strings.TrimLeft(typ, typePrefixes)
	if base == "" {
		return len(typ)
	}
	return min(len(typ)-len(base)+baseTypeEnd(base), len(typ))
}

// baseTypeEnd is typeEnd for a type without qualifiers and pointers in front.
// The result can be past the end of typ.
func baseTypeEnd(typ string) int {
	switch typ[0] {
	case '@': /* objects */
		return objectTypeEnd(typ)
	case 'b': /* bitfields */
		return len(typ) - len(strings.TrimLeft(typ[1:], digits))
	case '!': /* vectors */
		return bracketsEnd(typ, strings.TrimLeft(typ[min(2, len(typ)):], digits+","), ']')
	case '[': /* arrays */
		return bracketsEnd(typ, strings.TrimLeft(typ[1:], digits), ']')
	case '{': /* structures */
		return bracketsEnd(typ, typ[1:], '}')
	case '(': /* unions */
		return bracketsEnd(typ, typ[1:], ')')
	case '<': /* block func prototype */
		return bracketsEnd(typ, typ[1:], '>')
	default: /* basic types */
		return 1
	}
}

func objectTypeEnd(typ string) int {
	if strings.HasPrefix(typ, "@?") { /* Blocks */
		return 2
	}
	class, ok := strings.CutPrefix(typ, `@"`)
	if !ok {
		return 1
	}
	_, rest, _ := strings.Cut(class, `"`)
	return len(typ) - len(rest)
}

// bracketsEnd returns the offset in typ behind the end bracket that closes
// inner, which is the rest of typ from inside the brackets on.
func bracketsEnd(typ, inner string, end byte) int {
	return len(typ) - len(inner) + subtypeUntil(inner, end) + 1
}

func subtypeUntil(typ string, end byte) int {
	var level int
	head := typ
	for len(typ) > 0 {
		if level == 0 && typ[0] == end {
			return len(head) - len(typ)
		}
		switch typ[0] {
		case ']', '}', ')', '>':
			level -= 1
		case '[', '{', '(', '<':
			level += 1
		}
		typ = typ[1:]
	}
	return 0
}

// CutType splits typ into its first type and the rest. A malformed or truncated
// type ends at most where typ does. ok is false if there is no type.
func CutType(typ string) (string, string, bool) {
	if len(typ) == 0 {
		return "", "", false
	}
	if len(typ) > 1 && strings.TrimLeft(typ, typePrefixes) == "" {
		return "", typ[1:], false
	}
	end := typeEnd(typ)
	return typ[:end], typ[end:], true
}

func getNumberOfArguments(types string) int {
	var nargs int
	// First, skip the return type
	types = skipFirstType(types)
	// Next, skip stack size
	types = strings.TrimLeft(types, "0123456789")
	// Now, we have the arguments - count how many
	for len(types) > 0 {
		// Traverse argument type
		types = skipFirstType(types)
		// Skip GNU runtime's register parameter hint
		types = strings.TrimPrefix(types, "+")
		// Traverse (possibly negative) argument offset
		types = strings.TrimPrefix(types, "-")
		types = strings.TrimLeft(types, "0123456789")
		// Made it past an argument
		nargs++
	}
	return nargs
}

func getArguments(encArgs string) []methodEncodedArg {
	return getNestedArguments(encArgs, 0)
}

func getNestedArguments(encArgs string, depth int) []methodEncodedArg {
	var args []methodEncodedArg
	t, rest, ok := CutType(encArgs)
	for ok {
		i := 0
		for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
			i++
		}
		args = append(args, methodEncodedArg{
			EncType:   t,
			DecType:   decodeNestedType(t, depth),
			StackSize: rest[:i],
		})
		t, rest, ok = CutType(rest[i:])
	}
	return args
}

func encodingGetSizeOfArguments(typedesc string) uint {
	var stackSize uint

	stackSize = 0
	typedesc = skipFirstType(typedesc)

	for i := 0; i < len(typedesc); i++ {
		if typedesc[i] >= '0' && typedesc[i] <= '9' {
			stackSize = stackSize*10 + uint(typedesc[i]-'0')
		} else {
			break
		}
	}

	return stackSize
}
