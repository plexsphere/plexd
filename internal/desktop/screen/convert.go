package screen

import (
	"encoding/binary"
	"image"
)

// The conversion from blue, green, red to the YCbCr the encoder takes: BT.601
// in studio range (Y 16 to 235, Cb and Cr 16 to 240), in 16-bit fixed point.
// The coefficients are the rows of the full-range BT.601 matrix scaled by
// 219/255 for Y and 224/255 for Cb and Cr, in units of 1/65536. The Cb and Cr
// rows sum to zero, so a grey pixel has no chroma.
const (
	yR, yG, yB    = 16829, 33039, 6416
	cbR, cbG, cbB = -9714, -19070, 28784
	crR, crG, crB = 28784, -24103, -4681
)

// Every picture passes through these loops, 62 million pixels a second at
// 1080p, so they work on several values at once: two lanes of 32 bits in a
// uint64, or four of 16 bits. No sum below outgrows its lane.
const (
	lanes32 = 0x000000ff_000000ff
	lanes16 = 0x00ff00ff_00ff00ff

	// yOffset is the 16 that black has in studio range, and the half that
	// rounds to the nearest value, in both lanes.
	yOffset = (16<<16 + 1<<15) * (1 + 1<<32)

	// A chroma sample is made from the sum of four pixels, hence the two more
	// bits. The lower lane holds Cb and the upper one Cr, so one multiplication
	// per colour serves both.
	chromaShift  = 18
	chromaOffset = (128<<chromaShift + 1<<(chromaShift-1)) * (1 + 1<<32)
	chromaR      = cbR + crR<<32
	chromaG      = cbG + crG<<32
	chromaB      = cbB + crB<<32
)

// toI420 converts src into dst, a 4:2:0 picture of the same size. A picture
// with an odd width or height repeats its last column or row for the chroma of
// the edge.
func toI420(dst *image.YCbCr, src *Image) {
	w, h := src.Width, src.Height
	for y := range h {
		lumaRow(dst.Y[y*dst.YStride:][:w], src.Pix[y*src.Stride:][:w*4])
	}
	for y := 0; y < h; y += 2 {
		top := src.Pix[y*src.Stride:][:w*4]
		bottom := src.Pix[min(y+1, h-1)*src.Stride:][:w*4]
		cb := dst.Cb[y/2*dst.CStride:][:(w+1)/2]
		cr := dst.Cr[y/2*dst.CStride:][:(w+1)/2]
		chromaRow(cb[:w/2], cr[:w/2], top, bottom)
		if w%2 != 0 {
			var above, below [8]byte
			copy(above[:4], top[4*(w-1):])
			copy(above[4:], top[4*(w-1):])
			copy(below[:4], bottom[4*(w-1):])
			copy(below[4:], bottom[4*(w-1):])
			chromaRow(cb[w/2:], cr[w/2:], above[:], below[:])
		}
	}
}

// lumaRow writes the Y of one row of pixels.
func lumaRow(luma, pix []byte) {
	for len(luma) >= 8 && len(pix) >= 32 {
		a := lumaOfTwo(binary.LittleEndian.Uint64(pix))
		b := lumaOfTwo(binary.LittleEndian.Uint64(pix[8:]))
		c := lumaOfTwo(binary.LittleEndian.Uint64(pix[16:]))
		d := lumaOfTwo(binary.LittleEndian.Uint64(pix[24:]))
		// The result is bits 16 to 23 of each lane. Two pairs fit into each
		// other, and the upper half then closes the gaps of the lower one.
		const result = 0x00ff0000_00ff0000
		ab := a&result>>16 | b&result
		cd := c&result>>16 | d&result
		ab |= ab >> 24
		cd |= cd >> 24
		binary.LittleEndian.PutUint64(luma, ab&0xffffffff|cd<<32)
		luma, pix = luma[8:], pix[32:]
	}
	for i := range luma {
		luma[i] = uint8(lumaOfTwo(uint64(binary.LittleEndian.Uint32(pix[4*i:]))) >> 16)
	}
}

// lumaOfTwo returns the Y of two pixels, each in bits 16 to 23 of its lane.
func lumaOfTwo(p uint64) uint64 {
	return yB*(p&lanes32) + yG*(p>>8&lanes32) + yR*(p>>16&lanes32) + yOffset
}

// chromaRow writes one Cb and one Cr for every two pixels of two rows.
func chromaRow(cb, cr, top, bottom []byte) {
	cr = cr[:len(cb)]
	for i := range cb {
		t := binary.LittleEndian.Uint64(top[8*i:])
		b := binary.LittleEndian.Uint64(bottom[8*i:])
		blueRed := t&lanes16 + b&lanes16
		green := t>>8&lanes16 + b>>8&lanes16
		blueRed += blueRed >> 32
		green += green >> 32
		sum := chromaB*int64(blueRed&0xffff) + chromaR*int64(blueRed>>16&0xffff) + chromaG*int64(green&0xffff) + chromaOffset
		cb[i] = uint8(sum >> chromaShift)
		cr[i] = uint8(sum >> (chromaShift + 32))
	}
}

// halve makes dst the picture src at half its size in each direction. Every
// pixel is the mean of four; an odd last column or row is left out.
func halve(dst, src *Image) {
	w, h := src.Width/2, src.Height/2
	dst.Resize(w, h)
	for y := range h {
		top := src.Pix[2*y*src.Stride:][:w*8]
		bottom := src.Pix[(2*y+1)*src.Stride:][:w*8]
		out := dst.Pix[y*dst.Stride:][:w*4]
		for i := 0; i+4 <= len(out); i += 4 {
			t := binary.LittleEndian.Uint64(top[2*i:])
			b := binary.LittleEndian.Uint64(bottom[2*i:])
			const round = 0x00020002
			even := t&lanes16 + b&lanes16
			odd := t>>8&lanes16 + b>>8&lanes16
			e := uint32(even) + uint32(even>>32) + round
			o := uint32(odd) + uint32(odd>>32) + round
			binary.LittleEndian.PutUint32(out[i:], e>>2&0x00ff00ff|o>>2&0x00ff00ff<<8)
		}
	}
}
