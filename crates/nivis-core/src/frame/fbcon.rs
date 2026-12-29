use super::font8x8::FONT8X8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelMask {
    pub size: u8,
    pub shift: u8,
}

impl ChannelMask {
    pub const fn new(size: u8, shift: u8) -> Self {
        Self { size, shift }
    }
}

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

    pub const fn width(&self) -> u32 {
        self.width
    }

    pub const fn height(&self) -> u32 {
        self.height
    }

    pub const fn pitch(&self) -> u32 {
        self.pitch
    }

    fn put_raw(&self, x: u32, y: u32, rgb: u32) {
        if x >= self.width || y >= self.height {
            return;
        }
        let offset = (y as usize) * (self.pitch as usize) + (x as usize) * 4;
        let value = channel((rgb >> 16) as u8, self.red)
            | channel((rgb >> 8) as u8, self.green)
            | channel(rgb as u8, self.blue);
        unsafe {
            (self.data.add(offset) as *mut u32).write_volatile(value);
        }
    }

    pub fn set_pixel(&self, x: i64, y: i64, rgb: u32) {
        if x < 0 || y < 0 {
            return;
        }
        self.put_raw(x as u32, y as u32, rgb);
    }

    pub fn fill(&self, rgb: u32) {
        for y in 0..self.height {
            for x in 0..self.width {
                self.put_raw(x, y, rgb);
            }
        }
    }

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

    pub fn draw_line(&self, x0: i64, y0: i64, x1: i64, y1: i64, rgb: u32) {
        self.draw_line_thick(x0, y0, x1, y1, rgb, 1);
    }

    fn brush(&self, x: i64, y: i64, radius: i64, rgb: u32) {
        for oy in -radius..=radius {
            for ox in -radius..=radius {
                self.set_pixel(x + ox, y + oy, rgb);
            }
        }
    }

    pub fn draw_flake(&self, cx: i64, cy: i64, radius: i64, spoke_rgb: u32, core_rgb: u32) {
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
            pen_x += 9 * scale;
        }
    }
}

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
        let screen = unsafe { Screen::try_new(0x1000 as *mut u8, 8, 2, 64, r, g, b) };
        let screen = screen.expect("sane spec must be accepted");
        assert_eq!(screen.width(), 8);
        assert_eq!(screen.height(), 2);
        assert_eq!(screen.pitch(), 64);
    }

    #[test]
    fn try_new_rejects_broken_specs() {
        let (r, g, b) = rgb_masks();
        let screen = unsafe { Screen::try_new(0x1000 as *mut u8, 8, 2, 28, r, g, b) };
        assert!(screen.is_none());
        let screen = unsafe { Screen::try_new(core::ptr::null_mut(), 8, 2, 64, r, g, b) };
        assert!(screen.is_none());
        let screen = unsafe { Screen::try_new(0x1000 as *mut u8, 0, 2, 64, r, g, b) };
        assert!(screen.is_none());
        let screen =
            unsafe { Screen::try_new(0x1000 as *mut u8, 8, 2, 64, ChannelMask::new(0, 0), g, b) };
        assert!(screen.is_none());
    }

    #[test]
    fn drawing_writes_pixels_inside_the_framebuffer() {
        let (r, g, b) = rgb_masks();
        let buf = Box::leak(Box::new([0u8; 128]));
        let screen = unsafe { Screen::try_new(buf.as_mut_ptr(), 8, 2, 64, r, g, b) }
            .expect("sane spec must be accepted");

        screen.draw_line(-100, -100, 1000, 1000, 0xffffff);
        screen.set_pixel(-1, 0, 0xffffff);
        screen.set_pixel(8, 0, 0xffffff);
        screen.set_pixel(0, 2, 0xffffff);

        assert_eq!(&buf[0..4], &[0xff, 0xff, 0xff, 0x00]);
        assert_eq!(&buf[68..72], &[0xff, 0xff, 0xff, 0x00]);
        assert_eq!(&buf[4..8], &[0, 0, 0, 0]);
    }
}
