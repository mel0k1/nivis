//! Framebuffer drawing owned by the frame: pixels, text and the nivis flake.
//!
//! The frame holds the only raw pointer into framebuffer memory. Everything
//! above it works through safe calls: `fill`, `draw_text`, `draw_flake`.
//! Phase 1 renders 32-bit framebuffers, which is what QEMU's VGA provides.

use super::font8x8::FONT8X8;

/// Placement of one colour channel inside a framebuffer pixel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelMask {
    /// Number of bits the channel occupies.
    pub size: u8,
    /// Bit offset of the channel's lowest bit.
    pub shift: u8,
}

impl ChannelMask {
    /// Mask for a channel of `size` bits at `shift`.
    pub const fn new(size: u8, shift: u8) -> Self {
        Self { size, shift }
    }
}

/// A writable framebuffer the frame exposes as a drawing surface.
///
/// Phase 1 speaks four bytes per pixel only: `try_new` reports anything
/// else as unusable instead of writing garbage into unknown formats.
pub struct Screen {
    data: *mut u8,
    width: u32,
    height: u32,
    pitch: u32,
    red: ChannelMask,
    green: ChannelMask,
    blue: ChannelMask,
}

impl Screen {
    /// # Safety
    ///
    /// `data` must point to writable framebuffer memory of at least
    /// `pitch * height` bytes, as reported by the boot protocol. The frame
    /// keeps the pointer for the whole kernel lifetime: boot framebuffers
    /// are never reclaimed while the kernel runs.
    ///
    /// Returns `None` for specs phase 1 does not render.
    pub unsafe fn try_new(
        data: *mut u8,
        width: u32,
        height: u32,
        pitch: u32,
        red: ChannelMask,
        green: ChannelMask,
        blue: ChannelMask,
    ) -> Option<Self> {
        if data.is_null() || width == 0 || height == 0 {
            return None;
        }
        // Four bytes per pixel is the only supported layout; a smaller pitch
        // means fewer bytes per pixel, a bigger one is padding.
        if pitch < width * 4 {
            return None;
        }
        if red.size == 0 || green.size == 0 || blue.size == 0 {
            return None;
        }
        Some(Self {
            data,
            width,
            height,
            pitch,
            red,
            green,
            blue,
        })
    }

    /// Horizontal resolution in pixels.
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Vertical resolution in pixels.
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Bytes per scanline.
    pub const fn pitch(&self) -> u32 {
        self.pitch
    }

    /// Writes one pixel; out-of-range coordinates are dropped silently.
    fn put_raw(&self, x: u32, y: u32, rgb: u32) {
        if x >= self.width || y >= self.height {
            return;
        }
        let offset = (y as usize) * (self.pitch as usize) + (x as usize) * 4;
        let value = channel((rgb >> 16) as u8, self.red)
            | channel((rgb >> 8) as u8, self.green)
            | channel(rgb as u8, self.blue);
        // The framebuffer is device memory outside anything the compiler
        // could have cached, so every write goes out as a volatile store.
        unsafe {
            (self.data.add(offset) as *mut u32).write_volatile(value);
        }
    }

    /// Draws one pixel with signed, possibly out-of-bounds coordinates.
    pub fn set_pixel(&self, x: i64, y: i64, rgb: u32) {
        if x < 0 || y < 0 {
            return;
        }
        self.put_raw(x as u32, y as u32, rgb);
    }

    /// Fills the whole screen with one colour.
    pub fn fill(&self, rgb: u32) {
        for y in 0..self.height {
            for x in 0..self.width {
                self.put_raw(x, y, rgb);
            }
        }
    }

    /// Draws a line with integer DDA stepping, `thickness` pixels wide.
    ///
    /// Each step point gets a square brush of radius `thickness / 2`, so the
    /// line reads uniformly in every direction.
    pub fn draw_line_thick(&self, x0: i64, y0: i64, x1: i64, y1: i64, rgb: u32, thickness: u32) {
        let (dx, dy) = (x1 - x0, y1 - y0);
        let steps = dx.abs().max(dy.abs());
        let radius = (thickness / 2) as i64;
        if steps == 0 {
            self.brush(x0, y0, radius, rgb);
            return;
        }
        for i in 0..=steps {
            self.brush(x0 + dx * i / steps, y0 + dy * i / steps, radius, rgb);
        }
    }

    /// Draws a line with integer DDA stepping, one pixel wide.
    pub fn draw_line(&self, x0: i64, y0: i64, x1: i64, y1: i64, rgb: u32) {
        self.draw_line_thick(x0, y0, x1, y1, rgb, 1);
    }

    /// Plots a filled square of `2 * radius + 1` pixels around one point.
    fn brush(&self, x: i64, y: i64, radius: i64, rgb: u32) {
        for oy in -radius..=radius {
            for ox in -radius..=radius {
                self.set_pixel(x + ox, y + oy, rgb);
            }
        }
    }

    /// Draws the nivis snowflake: six spokes, branches, a hexagon core.
    pub fn draw_flake(&self, cx: i64, cy: i64, radius: i64, spoke_rgb: u32, core_rgb: u32) {
        // Unit vectors of the six spoke directions, scaled by 1000.
        const DIRS: [(i64, i64); 6] = [
            (1000, 0),
            (500, 866),
            (-500, 866),
            (-1000, 0),
            (-500, -866),
            (500, -866),
        ];
        for (i, &(dx, dy)) in DIRS.iter().enumerate() {
            self.draw_line_thick(
                cx,
                cy,
                cx + dx * radius / 1000,
                cy + dy * radius / 1000,
                spoke_rgb,
                3,
            );
            // Branches start at half of the spoke and grow 60 degrees off it.
            let (bx, by) = (cx + dx * radius / 2 / 1000, cy + dy * radius / 2 / 1000);
            let branch = radius * 35 / 100;
            for side in [1, 5] {
                let (bdx, bdy) = DIRS[(i + side) % 6];
                self.draw_line_thick(
                    bx,
                    by,
                    bx + bdx * branch / 1000,
                    by + bdy * branch / 1000,
                    spoke_rgb,
                    2,
                );
            }
        }
        // Hexagon core, one line per edge.
        let core = radius / 5;
        for i in 0..6 {
            let (ax, ay) = DIRS[i];
            let (bx, by) = DIRS[(i + 1) % 6];
            self.draw_line_thick(
                cx + ax * core / 1000,
                cy + ay * core / 1000,
                cx + bx * core / 1000,
                cy + by * core / 1000,
                core_rgb,
                2,
            );
        }
    }

    /// Draws `text` with the 8x8 font, scaled on both axes.
    pub fn draw_text(&self, x: i64, y: i64, text: &str, rgb: u32, scale: u32) {
        let scale = scale.max(1) as i64;
        let mut pen_x = x;
        for ch in text.chars() {
            let index = (ch as usize) & 0x7f;
            let glyph = &FONT8X8[index * 8..][..8];
            for (row, bits) in glyph.iter().enumerate() {
                for col in 0..8u32 {
                    if bits & (1u8 << col) != 0 {
                        for sy in 0..scale {
                            for sx in 0..scale {
                                self.set_pixel(
                                    pen_x + col as i64 * scale + sx,
                                    y + row as i64 * scale + sy,
                                    rgb,
                                );
                            }
                        }
                    }
                }
            }
            pen_x += 9 * scale; // 8 columns plus one column of spacing
        }
    }
}

/// Scales one colour byte into its channel position inside the pixel.
fn channel(byte: u8, mask: ChannelMask) -> u32 {
    if mask.size == 0 || mask.size > 8 {
        return 0;
    }
    let shrunk = byte >> (8 - mask.size);
    (shrunk as u32) << mask.shift
}

#[cfg(test)]
mod tests {
    use super::{ChannelMask, Screen};

    fn rgb_masks() -> (ChannelMask, ChannelMask, ChannelMask) {
        (
            ChannelMask::new(8, 16),
            ChannelMask::new(8, 8),
            ChannelMask::new(8, 0),
        )
    }

    #[test]
    fn try_new_accepts_a_sane_spec() {
        let (r, g, b) = rgb_masks();
        // 8 pixels wide, 2 tall, 64-byte pitch: plenty of room for 4 bpp.
        let screen = unsafe { Screen::try_new(0x1000 as *mut u8, 8, 2, 64, r, g, b) };
        let screen = screen.expect("sane spec must be accepted");
        assert_eq!(screen.width(), 8);
        assert_eq!(screen.height(), 2);
        assert_eq!(screen.pitch(), 64);
    }

    #[test]
    fn try_new_rejects_broken_specs() {
        let (r, g, b) = rgb_masks();
        // Pitch too small for 4 bytes per pixel (needs 8 * 4 = 32).
        let screen = unsafe { Screen::try_new(0x1000 as *mut u8, 8, 2, 28, r, g, b) };
        assert!(screen.is_none());
        // Null framebuffer pointer.
        let screen = unsafe { Screen::try_new(core::ptr::null_mut(), 8, 2, 64, r, g, b) };
        assert!(screen.is_none());
        // Zero-sized screen.
        let screen = unsafe { Screen::try_new(0x1000 as *mut u8, 0, 2, 64, r, g, b) };
        assert!(screen.is_none());
        // A channel without bits.
        let screen =
            unsafe { Screen::try_new(0x1000 as *mut u8, 8, 2, 64, ChannelMask::new(0, 0), g, b) };
        assert!(screen.is_none());
    }

    #[test]
    fn drawing_writes_pixels_inside_the_framebuffer() {
        let (r, g, b) = rgb_masks();
        // 8x2 screen at a 64-byte pitch: 128 bytes of real memory to draw on.
        let buf = Box::leak(Box::new([0u8; 128]));
        let screen = unsafe { Screen::try_new(buf.as_mut_ptr(), 8, 2, 64, r, g, b) }
            .expect("sane spec must be accepted");

        // The line passes through (0,0) and (1,1), both inside the screen;
        // the other calls land out of bounds and must be dropped.
        screen.draw_line(-100, -100, 1000, 1000, 0xffffff);
        screen.set_pixel(-1, 0, 0xffffff);
        screen.set_pixel(8, 0, 0xffffff);
        screen.set_pixel(0, 2, 0xffffff);

        // White pixel, little-endian, exactly where the line crossed.
        assert_eq!(&buf[0..4], &[0xff, 0xff, 0xff, 0x00]);
        assert_eq!(&buf[68..72], &[0xff, 0xff, 0xff, 0x00]);
        // Pixel (1,0) was never touched.
        assert_eq!(&buf[4..8], &[0, 0, 0, 0]);
    }
}
