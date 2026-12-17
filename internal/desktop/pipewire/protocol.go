//go:build linux

package pipewire

import (
	"fmt"
	"strconv"
)

// noID stands for no object or no memory: -1 as an unsigned number.
const noID = ^uint32(0)

// The objects of the connection. The first two exist from the start, and the
// client numbers the ones it creates.
const (
	coreObject   = 0
	clientObject = 1
	nodeObject   = 2
	linkObject   = 3
)

// What the client asks of the core, the client object and its own node.
const (
	coreHello         = 1
	corePong          = 3
	coreCreateObject  = 6
	coreDestroyObject = 7

	clientUpdateProperties = 2

	nodeUpdate     = 2
	nodePortUpdate = 3
	nodeSetActive  = 4
)

// What the core and the node report.
const (
	corePing         = 2
	coreError        = 3
	coreRemoveID     = 4
	coreBoundID      = 5
	coreAddMemory    = 6
	coreRemoveMemory = 7

	nodeTransport      = 0
	nodeSetIO          = 2
	nodeCommand        = 4
	nodePortSetParam   = 7
	nodePortUseBuffers = 8
	nodePortSetIO      = 9
	nodeSetActivation  = 10
	nodePortSetMixInfo = 11
)

const (
	protocolVersion   = 3
	clientNodeVersion = 6
	linkVersion       = 3
)

// The commands a node gets.
const (
	commandSuspend = 0
	commandPause   = 1
	commandStart   = 2
)

// The parameters of a port, and how it offers them.
const (
	paramEnumFormat = 3
	paramFormat     = 4
	paramBuffers    = 5
	paramIO         = 7

	paramReadable = 1 << 1
	paramWritable = 1 << 2
)

// The areas a node and a port exchange data through.
const (
	ioBuffers  = 1
	ioPosition = 7

	ioBuffersBytes = 8
)

const (
	objectFormat       = 0x40003
	objectParamBuffers = 0x40004
	objectParamIO      = 0x40006
)

// The properties of a video format and the values this client takes.
const (
	formatMediaType    = 1
	formatMediaSubtype = 2
	formatVideoFormat  = 0x20001
	formatVideoSize    = 0x20003
	formatVideoRate    = 0x20004
	formatVideoMaxRate = 0x20005

	mediaVideo = 2
	mediaRaw   = 1
	// videoBGRx is the byte order of a screen.Image.
	videoBGRx = 8
)

// The properties of a port's buffers.
const (
	buffersCount    = 1
	buffersBlocks   = 2
	buffersSize     = 3
	buffersStride   = 4
	buffersDataType = 6
)

// The properties of an area a port can exchange data through.
const (
	ioParamID   = 1
	ioParamSize = 2
)

// What a block of memory is, and how the data of a buffer names it.
const (
	dataMemFd = 2
	dataMemID = 4
)

const (
	bytesPerPixel = 4
	// maxSide bounds the width and the height of a picture.
	maxSide = 16384
	// maxRate is how often per second Mutter copies the picture at most. The
	// agent captures 30 times a second, and a 144 Hz monitor would make Mutter
	// copy most pictures for nothing. The limit is above 30 because Mutter
	// takes a picture that comes a little early for one too many: with 30 it
	// skipped every third one of a 60 Hz monitor, which left 22 per second.
	maxRate = 40

	// The client keeps one buffer while it shows its picture and can need a
	// second for as long as that one is copied, so Mutter runs dry with two.
	minBuffers     = 3
	defaultBuffers = 4
	maxBuffers     = 8
	// maxAnnouncedBuffers is the daemon's own limit.
	maxAnnouncedBuffers = 64
)

const maxInt32 = 1<<31 - 1

// videoFormat is what the two ends agreed on. The pixels are always BGRx.
type videoFormat struct{ width, height int }

func helloMessage() []byte { return podStruct(podInt(protocolVersion)) }

func clientProperties() []byte {
	return podStruct(podDict("application.name", "plexd"))
}

func createNode() []byte {
	return podStruct(
		podString("client-node"), podString("PipeWire:Interface:ClientNode"), podInt(clientNodeVersion),
		podDict("node.name", "plexd-desktop", "media.class", "Stream/Input/Video"),
		podInt(nodeObject))
}

// createLink links output, the node that delivers the picture, to input, this
// client's own. Both are global ids.
func createLink(output, input uint32) []byte {
	return podStruct(
		podString("link-factory"), podString("PipeWire:Interface:Link"), podInt(linkVersion),
		podDict("link.output.node", strconv.FormatUint(uint64(output), 10),
			"link.input.node", strconv.FormatUint(uint64(input), 10)),
		podInt(linkObject))
}

func destroyLink() []byte { return podStruct(podInt(linkObject)) }

// updateNode announces a node with one input port and none for output.
func updateNode() []byte {
	const (
		changesParams, changesInfo = 1 << 0, 1 << 1
		infoHasFlags               = 1 << 0
	)
	return podStruct(podInt(changesParams|changesInfo), podInt(0),
		podStruct(
			podInt(1), podInt(0),
			// PipeWire 1.6.2 crashes on an update that names the properties
			// among its changes and carries none, so it names the flags only.
			podLong(infoHasFlags), podLong(0),
			podInt(0), podInt(0)))
}

func activateNode() []byte { return podStruct(pod(typeBool, appendWords(nil, 1))) }

// offeredFormat is the one format the port takes. It names no modifier, which
// asks Mutter for pictures in shared memory instead of on the GPU.
func offeredFormat() []byte {
	return podObject(objectFormat, paramEnumFormat,
		podProperty(formatMediaType, podID(mediaVideo)),
		podProperty(formatMediaSubtype, podID(mediaRaw)),
		podProperty(formatVideoFormat, podID(videoBGRx)),
		podProperty(formatVideoSize, podChoice(choiceRange, typeRectangle, 2, 1280, 720, 1, 1, maxSide, maxSide)),
		// Mutter sends a picture when the screen changes, which is the rate 0.
		podProperty(formatVideoRate, podChoice(choiceRange, typeFraction, 2, 0, 1, 0, 1, 60, 1)),
		podProperty(formatVideoMaxRate, podChoice(choiceRange, typeFraction, 2, maxRate, 1, 1, 1, maxRate, 1)))
}

// portUpdate announces the input port, with format once it is set.
func portUpdate(format *videoFormat) []byte {
	const (
		input, port                = 0, 0
		changesParams, changesInfo = 1 << 0, 1 << 1
		infoHasFlags, infoHasRate  = 1 << 0, 1 << 1
		infoHasProperties          = 1 << 2
		infoHasParams              = 1 << 3
	)
	params := [][]byte{offeredFormat()}
	changes, formatAccess := int64(infoHasFlags|infoHasRate|infoHasProperties|infoHasParams), int32(paramWritable)
	properties := []string{"port.name", "input_0"}
	if format != nil {
		changes, formatAccess, properties = infoHasParams, paramReadable|paramWritable, nil
		width, height := uint32(format.width), uint32(format.height)
		stride := width * bytesPerPixel
		params = append(params,
			podObject(objectFormat, paramFormat,
				podProperty(formatMediaType, podID(mediaVideo)),
				podProperty(formatMediaSubtype, podID(mediaRaw)),
				podProperty(formatVideoFormat, podID(videoBGRx)),
				podProperty(formatVideoSize, podSize(width, height))),
			podObject(objectParamBuffers, paramBuffers,
				podProperty(buffersCount, podChoice(choiceRange, typeInt, 1, defaultBuffers, minBuffers, maxBuffers)),
				podProperty(buffersBlocks, podInt(1)),
				podProperty(buffersSize, podChoice(choiceRange, typeInt, 1, stride*height, stride*height, maxInt32)),
				podProperty(buffersStride, podChoice(choiceRange, typeInt, 1, stride, stride, maxInt32)),
				podProperty(buffersDataType, podChoice(choiceFlags, typeInt, 1, 1<<dataMemFd))),
			podObject(objectParamIO, paramIO,
				podProperty(ioParamID, podID(ioBuffers)),
				podProperty(ioParamSize, podInt(ioBuffersBytes))))
	}
	info := [][]byte{podLong(changes), podLong(0), podInt(0), podInt(1), podInt(int32(len(properties) / 2))}
	for _, s := range properties {
		info = append(info, podString(s))
	}
	info = append(info, podInt(4),
		podID(paramEnumFormat), podInt(paramReadable),
		podID(paramFormat), podInt(formatAccess),
		podID(paramBuffers), podInt(paramReadable),
		podID(paramIO), podInt(paramReadable))

	// The direction is an Int here, not an Id as elsewhere.
	fields := [][]byte{podInt(input), podInt(port), podInt(changesParams | changesInfo), podInt(int32(len(params)))}
	fields = append(fields, params...)
	return podStruct(append(fields, podStruct(info...))...)
}

// The events this client acts on.
type (
	pingEvent  struct{ id, sequence uint32 }
	errorEvent struct {
		object uint32
		result int32
		text   string
	}
	removedEvent struct{ object uint32 }
	boundEvent   struct{ object, global uint32 }
	memoryEvent  struct {
		id, kind uint32
		fd       int64
	}
	memoryGoneEvent struct{ id uint32 }

	// transportEvent hands the node its activation record, and the eventfd
	// that wakes it. The other descriptor is for the daemon's profiler.
	transportEvent struct {
		wake       int64
		activation region
	}
	nodeAreaEvent struct {
		kind uint32
		area region
	}
	commandEvent struct{ command uint32 }
	// formatEvent sets the format of the port, or clears it with nil.
	formatEvent  struct{ format *videoFormat }
	buffersEvent struct {
		mix     uint32
		buffers []announcedBuffer
	}
	portAreaEvent struct {
		mix, kind uint32
		area      region
	}
	// activationEvent adds a node to signal at the end of a cycle, or takes it
	// away when its record has no memory.
	activationEvent struct {
		node   uint32
		signal int64
		record region
	}
	// mixEvent says that a link was attached to the port, or with the peer
	// noID that it is gone.
	mixEvent struct{ mix, peer uint32 }
)

// announcedBuffer is one buffer of the port: the range that holds its
// bookkeeping, where in it the chunk lies, and the picture's own memory.
type announcedBuffer struct {
	shell  region
	chunk  uint64
	kind   uint32
	pixels region
}

// decode returns the event in a message of the daemon, or nil for one this
// client has no use for.
func decode(object uint32, opcode uint8, payload []byte) (any, error) {
	r := readStruct(payload)
	var event any
	switch object {
	case coreObject:
		event = r.coreEvent(opcode)
	case nodeObject:
		event = r.nodeEvent(opcode)
	default:
		return nil, nil
	}
	if r.err != nil {
		return nil, fmt.Errorf("event %d of object %d: %w", opcode, object, r.err)
	}
	return event, nil
}

func (r *reader) region() region {
	return region{memory: r.number(), offset: r.number(), size: r.number()}
}

func (r *reader) coreEvent(opcode uint8) any {
	switch opcode {
	case corePing:
		return pingEvent{id: r.number(), sequence: r.number()}
	case coreError:
		object, _, result := r.number(), r.number(), int32(r.number())
		return errorEvent{object: object, result: result, text: r.text()}
	case coreRemoveID:
		return removedEvent{object: r.number()}
	case coreBoundID:
		return boundEvent{object: r.number(), global: r.number()}
	case coreAddMemory:
		return memoryEvent{id: r.number(), kind: r.id(), fd: r.fd()}
	case coreRemoveMemory:
		return memoryGoneEvent{id: r.number()}
	}
	r.err = nil
	return nil
}

func (r *reader) nodeEvent(opcode uint8) any {
	switch opcode {
	case nodeTransport:
		wake, _ := r.fd(), r.fd()
		return transportEvent{wake: wake, activation: r.region()}
	case nodeSetIO:
		return nodeAreaEvent{kind: r.id(), area: r.region()}
	case nodeCommand:
		o := r.object()
		if o == nil {
			return nil
		}
		return commandEvent{command: o.id}
	case nodePortSetParam:
		_, _, param, _ := r.number(), r.number(), r.id(), r.number()
		if param != paramFormat {
			return nil
		}
		return r.format()
	case nodePortUseBuffers:
		return r.buffers()
	case nodePortSetIO:
		_, _, mix := r.number(), r.number(), r.number()
		return portAreaEvent{mix: mix, kind: r.id(), area: r.region()}
	case nodeSetActivation:
		return activationEvent{node: r.number(), signal: r.fd(), record: r.region()}
	case nodePortSetMixInfo:
		_, _, mix := r.number(), r.number(), r.number()
		return mixEvent{mix: mix, peer: r.number()}
	}
	r.err = nil
	return nil
}

func (r *reader) format() any {
	o := r.object()
	if o == nil {
		return formatEvent{}
	}
	for _, want := range []struct{ key, value uint32 }{
		{formatMediaType, mediaVideo}, {formatMediaSubtype, mediaRaw}, {formatVideoFormat, videoBGRx},
	} {
		got, err := o.properties[want.key].words(typeID, 1)
		if err != nil {
			r.err = err
			return nil
		}
		if got[0] != want.value {
			r.err = fmt.Errorf("the format has %d for property %#x where only %d was offered", got[0], want.key, want.value)
			return nil
		}
	}
	size, err := o.properties[formatVideoSize].words(typeRectangle, 2)
	if err != nil {
		r.err = err
		return nil
	}
	if size[0] == 0 || size[1] == 0 || size[0] > maxSide || size[1] > maxSide {
		r.err = fmt.Errorf("a picture of %d by %d is outside what was offered", size[0], size[1])
		return nil
	}
	return formatEvent{format: &videoFormat{width: int(size[0]), height: int(size[1])}}
}

func (r *reader) buffers() any {
	_, _, mix, _, count := r.number(), r.number(), r.number(), r.number(), r.number()
	if r.err == nil && count > maxAnnouncedBuffers {
		r.err = fmt.Errorf("%d buffers are over the limit", count)
	}
	event := buffersEvent{mix: mix}
	for ; count > 0 && r.err == nil; count-- {
		b := announcedBuffer{shell: r.region()}
		// The chunk follows the metadata, each piece of it padded.
		for metas := r.number(); metas > 0 && r.err == nil; metas-- {
			r.id()
			b.chunk += (uint64(r.number()) + 7) &^ 7
		}
		blocks := r.number()
		if r.err == nil && blocks != 1 {
			r.err = fmt.Errorf("a buffer of %d blocks where one was asked for", blocks)
		}
		b.kind, b.pixels.memory = r.id(), r.number()
		r.number()
		b.pixels.offset, b.pixels.size = r.number(), r.number()
		event.buffers = append(event.buffers, b)
	}
	return event
}
