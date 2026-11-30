package appicon

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"testing"
)

// encode builds a w×h PNG filled with bg, with an fg rectangle in the
// middle third.
func encode(t *testing.T, w, h int, bg, fg color.NRGBA) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			c := bg
			if x >= w/3 && x < 2*w/3 && y >= h/3 && y < 2*h/3 {
				c = fg
			}
			img.SetNRGBA(x, y, c)
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func decode(t *testing.T, data []byte) *image.NRGBA {
	t.Helper()
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if img.Bounds().Dx() != Size || img.Bounds().Dy() != Size {
		t.Fatalf("tile is %v, want %dx%d", img.Bounds(), Size, Size)
	}
	out := image.NewNRGBA(img.Bounds())
	for y := range Size {
		for x := range Size {
			out.Set(x, y, img.At(x, y))
		}
	}
	return out
}

var (
	blue = color.NRGBA{0x10, 0x40, 0xc0, 0xff}
	red  = color.NRGBA{0xe0, 0x20, 0x20, 0xff}
	none = color.NRGBA{}
)

func near(a, b color.NRGBA) bool {
	d := func(x, y uint8) bool { return x-y < 8 || y-x < 8 }
	return d(a.R, b.R) && d(a.G, b.G) && d(a.B, b.B) && d(a.A, b.A)
}

func TestAutoFit(t *testing.T) {
	cases := []struct {
		w, h int
		want string
	}{
		{100, 100, FitCover}, {105, 100, FitCover}, {100, 108, FitCover},
		{300, 100, FitContain}, {100, 200, FitContain}, {120, 100, FitContain},
	}
	for _, c := range cases {
		if got := autoFit(c.w, c.h); got != c.want {
			t.Errorf("autoFit(%d, %d) = %q, want %q", c.w, c.h, got, c.want)
		}
	}
}

// A wide logo on an opaque blue background: automatic settings fit it
// whole, with a margin painted in the border color.
func TestRenderWideLogoAuto(t *testing.T) {
	tile := decode(t, mustRender(t, encode(t, 300, 100, blue, red), FitAuto, BgAuto))
	if c := tile.NRGBAAt(2, 2); !near(c, blue) {
		t.Errorf("margin: want the border color %v, got %v", blue, c)
	}
	// The red center of the logo is kept in the middle of the tile.
	if c := tile.NRGBAAt(Size/2, Size/2); !near(c, red) {
		t.Errorf("center: want %v, got %v", red, c)
	}
	// Contain: above and below the scaled logo is margin, not image.
	if c := tile.NRGBAAt(Size/2, 40); !near(c, blue) {
		t.Errorf("band above the logo: got %v", c)
	}
}

// Cover crops the centered square: the red middle third of a wide image
// spans the full tile height.
func TestRenderCover(t *testing.T) {
	tile := decode(t, mustRender(t, encode(t, 300, 100, blue, red), FitCover, BgAuto))
	if c := tile.NRGBAAt(Size/2, 4); !near(c, blue) {
		t.Errorf("top edge of cover crop: got %v", c)
	}
	if c := tile.NRGBAAt(Size/2, Size/2); !near(c, red) {
		t.Errorf("center: got %v", c)
	}
}

func TestRenderBackgrounds(t *testing.T) {
	// A dark logo on a transparent background: automatic is white.
	logo := encode(t, 100, 100, none, blue)
	if c := decode(t, mustRender(t, logo, FitContain, BgAuto)).NRGBAAt(1, 1); !near(c, white) {
		t.Errorf("auto on transparent dark logo: got %v", c)
	}
	// A white logo on a transparent background: automatic is dark.
	whiteLogo := encode(t, 100, 100, none, color.NRGBA{0xff, 0xff, 0xff, 0xff})
	if c := decode(t, mustRender(t, whiteLogo, FitContain, BgAuto)).NRGBAAt(1, 1); !near(c, dark) {
		t.Errorf("auto on transparent white logo: got %v", c)
	}
	// Explicit choices override the detection.
	for bg, want := range map[string]color.NRGBA{BgWhite: white, BgDark: dark, BgTransparent: none} {
		if c := decode(t, mustRender(t, encode(t, 300, 100, blue, red), FitContain, bg)).NRGBAAt(1, 1); !near(c, want) {
			t.Errorf("bg %q: got %v, want %v", bg, c, want)
		}
	}
}

func TestRenderRejectsGarbage(t *testing.T) {
	if _, err := Render([]byte("not an image"), FitAuto, BgAuto); err == nil {
		t.Fatal("want an error for undecodable data")
	}
}

func mustRender(t *testing.T, data []byte, fit, bg string) []byte {
	t.Helper()
	out, err := Render(data, fit, bg)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
