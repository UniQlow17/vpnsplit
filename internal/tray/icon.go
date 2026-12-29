package tray

import (
	"bytes"
	"embed"
	"image"
	"image/draw"
	_ "image/png"
	"math"
	"sync"
)

//go:embed logo.png
var logoPNG embed.FS

// RGB is a colour of an icon.
type RGB struct{ R, G, B uint8 }

// Colour is the colour of the state badge: grey (off), green (on), red
// (a finding of the level danger).
func (i Icon) Colour() RGB {
	switch i {
	case IconOn:
		return RGB{46, 160, 67}
	case IconDanger:
		return RGB{220, 53, 69}
	}
	return RGB{128, 128, 128}
}

// Pixels draws the icon as a size x size picture of 32-bit pixels in the order
// B, G, R, A (as Windows wants them). The picture is the program logo; a disc
// of Colour in the bottom-right corner shows the state. The background stays
// transparent.
func (i Icon) Pixels(size int) []byte {
	if size < 1 {
		return nil
	}
	px := scaleLogo(size)
	stampBadge(px, size, i.Colour())
	return px
}

var (
	logoOnce sync.Once
	logoImg  *image.NRGBA
	logoErr  error
)

func programLogo() (*image.NRGBA, error) {
	logoOnce.Do(func() {
		b, err := logoPNG.ReadFile("logo.png")
		if err != nil {
			logoErr = err
			return
		}
		img, _, err := image.Decode(bytes.NewReader(b))
		if err != nil {
			logoErr = err
			return
		}
		r := img.Bounds()
		dst := image.NewNRGBA(image.Rect(0, 0, r.Dx(), r.Dy()))
		draw.Draw(dst, dst.Bounds(), img, r.Min, draw.Src)
		logoImg = dst
	})
	return logoImg, logoErr
}

// scaleLogo copies the logo into a size x size BGRA buffer.
func scaleLogo(size int) []byte {
	px := make([]byte, size*size*4)
	src, err := programLogo()
	if err != nil {
		panic("tray: logo.png: " + err.Error())
	}
	if src == nil {
		panic("tray: logo.png is empty")
	}
	sw, sh := src.Bounds().Dx(), src.Bounds().Dy()
	if sw == 0 || sh == 0 {
		return px
	}
	for y := 0; y < size; y++ {
		y0 := y * sh / size
		y1 := (y + 1) * sh / size
		if y1 <= y0 {
			y1 = y0 + 1
		}
		for x := 0; x < size; x++ {
			x0 := x * sw / size
			x1 := (x + 1) * sw / size
			if x1 <= x0 {
				x1 = x0 + 1
			}
			var rs, gs, bs, as, n int
			for yy := y0; yy < y1; yy++ {
				row := src.Pix[yy*src.Stride : yy*src.Stride+sw*4]
				for xx := x0; xx < x1; xx++ {
					i := xx * 4
					a := int(row[i+3])
					rs += int(row[i+0]) * a
					gs += int(row[i+1]) * a
					bs += int(row[i+2]) * a
					as += a
					n++
				}
			}
			if as == 0 {
				continue
			}
			o := (y*size + x) * 4
			px[o+0] = uint8(bs / as)
			px[o+1] = uint8(gs / as)
			px[o+2] = uint8(rs / as)
			px[o+3] = uint8(as / n)
		}
	}
	return px
}

// badgeRadius is the radius of the state disc. It stays inside the picture
// and large enough to read at the size of a notification icon.
func badgeRadius(size int) int {
	r := size / 5
	if r < 2 {
		r = 2
	}
	if r*2 >= size {
		r = size / 3
	}
	if r < 1 {
		r = 1
	}
	return r
}

// badgeCentre is the pixel at the middle of the state disc.
func badgeCentre(size int) (x, y int) {
	r := badgeRadius(size)
	return size - r - 1, size - r - 1
}

func stampBadge(px []byte, size int, c RGB) {
	r := badgeRadius(size)
	cx, cy := badgeCentre(size)
	rf := float64(r)
	for y := cy - r; y <= cy+r; y++ {
		if y < 0 || y >= size {
			continue
		}
		for x := cx - r; x <= cx+r; x++ {
			if x < 0 || x >= size {
				continue
			}
			d := math.Hypot(float64(x-cx), float64(y-cy))
			cover := clamp01(rf + 0.5 - d)
			if cover == 0 {
				continue
			}
			shade := 1.0
			if d > rf-math.Max(1, rf/4) {
				shade = 0.65
			}
			o := (y*size + x) * 4
			// the badge covers whatever was under it
			px[o+0] = uint8(float64(c.B) * shade)
			px[o+1] = uint8(float64(c.G) * shade)
			px[o+2] = uint8(float64(c.R) * shade)
			px[o+3] = uint8(cover * 255)
		}
	}
}

func clamp01(v float64) float64 { return math.Max(0, math.Min(1, v)) }
