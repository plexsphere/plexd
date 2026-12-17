//go:build linux

package pipewire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

// PipeWire encodes every message as a "plain old data" value, a pod: the size
// of its body, its type, the body, and padding to a multiple of eight bytes.
// Numbers are in the byte order of the machine, because the socket never
// leaves it.
var order = binary.NativeEndian

// The pod types this client reads or writes.
const (
	typeNone      = 1
	typeBool      = 2
	typeID        = 3
	typeInt       = 4
	typeLong      = 5
	typeString    = 8
	typeRectangle = 10
	typeFraction  = 11
	typeStruct    = 14
	typeObject    = 15
	typeFd        = 18
	typeChoice    = 19
)

// How a choice lists its values.
const (
	choiceRange = 1 // the default, the smallest, the largest
	choiceFlags = 4 // one value whose bits are all allowed
)

const (
	podHeaderBytes    = 8
	choiceHeaderBytes = 16
)

// errMalformed is returned for a message that does not decode.
var errMalformed = errors.New("malformed message")

func padded(n int) int { return (n + 7) &^ 7 }

func appendWords(b []byte, words ...uint32) []byte {
	for _, w := range words {
		b = order.AppendUint32(b, w)
	}
	return b
}

func pod(typ uint32, body []byte) []byte {
	b := make([]byte, podHeaderBytes+padded(len(body)))
	order.PutUint32(b, uint32(len(body)))
	order.PutUint32(b[4:], typ)
	copy(b[podHeaderBytes:], body)
	return b
}

func podInt(v int32) []byte      { return pod(typeInt, appendWords(nil, uint32(v))) }
func podID(v uint32) []byte      { return pod(typeID, appendWords(nil, v)) }
func podLong(v int64) []byte     { return pod(typeLong, order.AppendUint64(nil, uint64(v))) }
func podString(s string) []byte  { return pod(typeString, append([]byte(s), 0)) }
func podSize(w, h uint32) []byte { return pod(typeRectangle, appendWords(nil, w, h)) }

func podStruct(fields ...[]byte) []byte { return pod(typeStruct, slices.Concat(fields...)) }

// podDict is a dictionary: the number of entries, then each key and value.
func podDict(pairs ...string) []byte {
	fields := [][]byte{podInt(int32(len(pairs) / 2))}
	for _, s := range pairs {
		fields = append(fields, podString(s))
	}
	return podStruct(fields...)
}

// podObject is an object of type typ. Each property comes from podProperty.
func podObject(typ, id uint32, properties ...[]byte) []byte {
	return pod(typeObject, append(appendWords(nil, typ, id), slices.Concat(properties...)...))
}

func podProperty(key uint32, value []byte) []byte {
	return append(appendWords(nil, key, 0), value...)
}

// podChoice offers several values of the pod type typ, each of words words.
func podChoice(kind, typ uint32, words int, values ...uint32) []byte {
	return pod(typeChoice, appendWords(appendWords(nil, kind, 0, uint32(words)*4, typ), values...))
}

// value is one decoded pod. Its body lies in the message it came from.
type value struct {
	typ  uint32
	body []byte
}

// fixed unwraps a choice to its first value, which is the one that counts in a
// format that is no longer an offer.
func (v value) fixed() (value, error) {
	if v.typ != typeChoice {
		return v, nil
	}
	if len(v.body) < choiceHeaderBytes {
		return value{}, fmt.Errorf("%w: a choice of %d bytes", errMalformed, len(v.body))
	}
	size, typ, values := order.Uint32(v.body[8:]), order.Uint32(v.body[12:]), v.body[choiceHeaderBytes:]
	if uint64(size) > uint64(len(values)) {
		return value{}, fmt.Errorf("%w: a choice without a value", errMalformed)
	}
	return value{typ: typ, body: values[:size]}, nil
}

// words returns the value as n 32-bit words of the pod type typ.
func (v value) words(typ uint32, n int) ([]uint32, error) {
	v, err := v.fixed()
	if err != nil {
		return nil, err
	}
	if v.typ != typ || len(v.body) < 4*n {
		return nil, fmt.Errorf("%w: type %d with %d bytes where type %d was expected", errMalformed, v.typ, len(v.body), typ)
	}
	words := make([]uint32, n)
	for i := range words {
		words[i] = order.Uint32(v.body[4*i:])
	}
	return words, nil
}

// nextPod splits the first pod off b. The padding after the last pod of a
// struct may be missing.
func nextPod(b []byte) (value, []byte, error) {
	if len(b) < podHeaderBytes {
		return value{}, nil, fmt.Errorf("%w: %d bytes where a value was expected", errMalformed, len(b))
	}
	size, typ, rest := order.Uint32(b), order.Uint32(b[4:]), b[podHeaderBytes:]
	if uint64(size) > uint64(len(rest)) {
		return value{}, nil, fmt.Errorf("%w: a value of %d bytes in %d", errMalformed, size, len(rest))
	}
	return value{typ: typ, body: rest[:size]}, rest[min(padded(int(size)), len(rest)):], nil
}

// reader reads the fields of a struct one after another. The first failure
// sticks: from then on every field reads as zero, and err says what was wrong.
type reader struct {
	rest []byte
	err  error
}

// readStruct reads the struct at the start of a message. The daemon may append
// a footer to it, which this client has no use for.
func readStruct(payload []byte) *reader {
	r := &reader{rest: payload}
	return &reader{rest: r.next(typeStruct).body, err: r.err}
}

func (r *reader) pod() value {
	if r.err != nil {
		return value{}
	}
	v, rest, err := nextPod(r.rest)
	if err != nil {
		r.err = err
		return value{}
	}
	r.rest = rest
	return v
}

func (r *reader) next(typ uint32) value {
	v := r.pod()
	if r.err == nil && v.typ != typ {
		r.err = fmt.Errorf("%w: type %d where type %d was expected", errMalformed, v.typ, typ)
		return value{}
	}
	return v
}

func (r *reader) word(typ uint32) uint32 {
	v := r.next(typ)
	if r.err == nil && len(v.body) < 4 {
		r.err = fmt.Errorf("%w: a number of %d bytes", errMalformed, len(v.body))
	}
	if r.err != nil {
		return 0
	}
	return order.Uint32(v.body)
}

// id reads an Id, and number an Int. The protocol sends ids of objects and of
// memory as Ints, so number is unsigned and -1 is noID.
func (r *reader) id() uint32     { return r.word(typeID) }
func (r *reader) number() uint32 { return r.word(typeInt) }

// fd reads the index of a descriptor in the message. It is -1 for none.
func (r *reader) fd() int64 {
	v := r.next(typeFd)
	if r.err == nil && len(v.body) < 8 {
		r.err = fmt.Errorf("%w: a descriptor index of %d bytes", errMalformed, len(v.body))
	}
	if r.err != nil {
		return -1
	}
	return int64(order.Uint64(v.body))
}

func (r *reader) text() string {
	v := r.pod()
	if r.err != nil || v.typ == typeNone {
		return ""
	}
	if v.typ != typeString {
		r.err = fmt.Errorf("%w: type %d where a text was expected", errMalformed, v.typ)
		return ""
	}
	before, _, _ := bytes.Cut(v.body, []byte{0})
	return string(before)
}

// object is a decoded object with its properties by key.
type object struct {
	id         uint32
	properties map[uint32]value
}

// object reads an object, or nil for none.
func (r *reader) object() *object {
	v := r.pod()
	if r.err != nil || v.typ == typeNone {
		return nil
	}
	if v.typ != typeObject || len(v.body) < 8 {
		r.err = fmt.Errorf("%w: type %d with %d bytes where an object was expected", errMalformed, v.typ, len(v.body))
		return nil
	}
	o := &object{id: order.Uint32(v.body[4:]), properties: make(map[uint32]value)}
	for rest := v.body[8:]; len(rest) > 0; {
		if len(rest) < 8 {
			r.err = fmt.Errorf("%w: a property of %d bytes", errMalformed, len(rest))
			return nil
		}
		key := order.Uint32(rest)
		property, after, err := nextPod(rest[8:])
		if err != nil {
			r.err = err
			return nil
		}
		o.properties[key] = property
		rest = after
	}
	return o
}
