// Package appicon turns an uploaded application icon into the square tile
// shown in the launcher and the admin pages.
//
// The original upload is kept unchanged; the tile is derived from it with
// two settings, so an administrator can change them without uploading the
// image again:
//
//   - Fit: "cover" fills the tile and crops what overflows (right for
//     square icons), "contain" shows the whole image with a margin (right
//     for wide logos). "" (automatic) picks cover for roughly square images
//     and contain otherwise.
//   - Background, behind transparent pixels and the contain margin:
//     "white", "dark", "transparent", or "" (automatic): the color of the
//     image's border when it is opaque, so a logo on a blue background gets
//     a blue tile; for a transparent border, white, or dark when the image
//     itself is light (a white logo meant for dark backgrounds).
//
// The tile is rendered once (on upload and when the settings change) and
// served as a PNG: the page's Content-Security-Policy forbids inline
// styles, so an arbitrary background color cannot be applied in CSS.
package appicon

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/color"
	_ "image/gif" // decoders registered for image.Decode
	_ "image/jpeg"
	"image/png"

	"golang.org/x/image/draw"
	_ "golang.org/x/image/webp"
)

// Size is the side of the rendered tile, in pixels: enough for the largest
// display (56 CSS pixels) on a 4x screen.
const Size = 256

// Fit and background settings; "" is automatic for both.
const (
	FitAuto    = ""
	FitCover   = "cover"
	FitContain = "contain"

	BgAuto        = ""
	BgWhite       = "white"
	BgDark        = "dark"
	BgTransparent = "transparent"
)

// Fits and Backgrounds list the explicit choices, for forms.
var (
	Fits        = []string{FitCover, FitContain}
	Backgrounds = []string{BgWhite, BgDark, BgTransparent}
)

// ValidFit and ValidBackground report whether a setting is known.
func ValidFit(s string) bool { return s == FitAuto || s == FitCover || s == FitContain }
func ValidBackground(s string) bool {
	return s == BgAuto || s == BgWhite || s == BgDark || s == BgTransparent
}

// containMarginPct is the share of the tile, in percent, left empty on
// each side in contain mode, so a logo does not touch the rounded corners.
const containMarginPct = 12

// squareTolerance bounds the aspect ratio treated as square by the
// automatic fit.
const squareTolerance = 0.1

var (
	white = color.NRGBA{0xff, 0xff, 0xff, 0xff}
	dark  = color.NRGBA{0x1f, 0x23, 0x28, 0xff}
)

// MaxSide is the largest width or height of an accepted icon, in pixels.
// It bounds the memory a decode takes (about 64 MiB at 4096×4096), far
// above what an icon needs.
const MaxSide = 4096

// ErrUndecodable is returned for an image no registered decoder reads, or
// one larger than MaxSide.
var ErrUndecodable = errors.New("appicon: unsupported or corrupt image")

// Render decodes an uploaded icon and returns its square tile as a PNG.
// An animated GIF contributes its first frame.
func Render(data []byte, fit, bg string) ([]byte, error) {
	// The header is read first: decoders allocate the whole image from
	// the dimensions it declares, so a few hundred bytes claiming
	// 60000×60000 pixels would cost gigabytes of memory.
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUndecodable, err)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > MaxSide || cfg.Height > MaxSide {
		return nil, fmt.Errorf("%w: %dx%d exceeds %dx%d", ErrUndecodable, cfg.Width, cfg.Height, MaxSide, MaxSide)
	}
	src, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUndecodable, err)
	}
	b := src.Bounds()
	if b.Empty() {
		return nil, ErrUndecodable
	}

	if fit == FitAuto {
		fit = autoFit(b.Dx(), b.Dy())
	}
	fill, opaque := background(src, bg)

	tile := image.NewNRGBA(image.Rect(0, 0, Size, Size))
	if opaque {
		draw.Draw(tile, tile.Bounds(), image.NewUniform(fill), image.Point{}, draw.Src)
	}

	var dst image.Rectangle
	srcRect := b
	switch fit {
	case FitContain:
		inner := Size - 2*Size*containMarginPct/100
		w, h := scaleToFit(b.Dx(), b.Dy(), inner)
		x, y := (Size-w)/2, (Size-h)/2
		dst = image.Rect(x, y, x+w, y+h)
	default: // cover: crop the centered square of the source
		side := min(b.Dx(), b.Dy())
		x := b.Min.X + (b.Dx()-side)/2
		y := b.Min.Y + (b.Dy()-side)/2
		srcRect = image.Rect(x, y, x+side, y+side)
		dst = tile.Bounds()
	}
	draw.CatmullRom.Scale(tile, dst, src, srcRect, draw.Over, nil)

	var out bytes.Buffer
	if err := png.Encode(&out, tile); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// autoFit fills the tile with roughly square images and fits the others.
func autoFit(w, h int) string {
	ratio := float64(w) / float64(h)
	if ratio >= 1-squareTolerance && ratio <= 1/(1-squareTolerance) {
		return FitCover
	}
	return FitContain
}

// scaleToFit returns w×h scaled so its longer side is box.
func scaleToFit(w, h, box int) (int, int) {
	if w >= h {
		return box, max(1, h*box/w)
	}
	return max(1, w*box/h), box
}

// background resolves the background setting to a color; opaque is false
// for a transparent tile.
func background(src image.Image, bg string) (fill color.NRGBA, opaque bool) {
	switch bg {
	case BgWhite:
		return white, true
	case BgDark:
		return dark, true
	case BgTransparent:
		return color.NRGBA{}, false
	}
	if c, ok := borderColor(src); ok {
		return c, true
	}
	if isLight(src) {
		return dark, true
	}
	return white, true
}

// borderColor averages the opaque pixels of the image's outer edge. ok is
// false when most of the edge is transparent.
func borderColor(src image.Image) (c color.NRGBA, ok bool) {
	b := src.Bounds()
	var r, g, bl, n, total uint64
	visit := func(x, y int) {
		total++
		px := color.NRGBAModel.Convert(src.At(x, y)).(color.NRGBA)
		if px.A < 128 {
			return
		}
		r += uint64(px.R)
		g += uint64(px.G)
		bl += uint64(px.B)
		n++
	}
	for x := b.Min.X; x < b.Max.X; x++ {
		visit(x, b.Min.Y)
		if b.Dy() > 1 {
			visit(x, b.Max.Y-1)
		}
	}
	for y := b.Min.Y + 1; y < b.Max.Y-1; y++ {
		visit(b.Min.X, y)
		if b.Dx() > 1 {
			visit(b.Max.X-1, y)
		}
	}
	if n == 0 || n*2 < total {
		return color.NRGBA{}, false
	}
	return color.NRGBA{uint8(r / n), uint8(g / n), uint8(bl / n), 0xff}, true
}

// isLight reports whether the visible pixels of the image are mostly light,
// as a white logo drawn for dark backgrounds is. It samples a grid rather
// than every pixel.
func isLight(src image.Image) bool {
	b := src.Bounds()
	stepX, stepY := max(1, b.Dx()/64), max(1, b.Dy()/64)
	var lum, weight float64
	for y := b.Min.Y; y < b.Max.Y; y += stepY {
		for x := b.Min.X; x < b.Max.X; x += stepX {
			px := color.NRGBAModel.Convert(src.At(x, y)).(color.NRGBA)
			if px.A < 128 {
				continue
			}
			a := float64(px.A) / 255
			lum += a * (0.2126*float64(px.R) + 0.7152*float64(px.G) + 0.0722*float64(px.B)) / 255
			weight += a
		}
	}
	return weight > 0 && lum/weight > 0.8
}
