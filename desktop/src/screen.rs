//! The screen: one picture in memory that the kernel copies from. Only what has changed is drawn and
//! copied, at once, so that nothing waits for a second picture.

use std::error::Error;
use std::fs::{File, OpenOptions};
use std::os::fd::{AsFd, BorrowedFd};

use desktop::Desktop;
use drm::buffer::{Buffer, DrmFourcc};
use drm::control::dumbbuffer::{DumbBuffer, DumbMapping};
use drm::control::{ClipRect, Device as ControlDevice, ModeTypeFlags, connector, framebuffer};
use smithay::backend::renderer::Bind;
use smithay::backend::renderer::damage::OutputDamageTracker;
use smithay::backend::renderer::pixman::PixmanRenderer;
use smithay::reexports::pixman::{FormatCode, Image};
use smithay::utils::Transform;

struct Card(File);

impl AsFd for Card {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl drm::Device for Card {}
impl ControlDevice for Card {}

pub struct Screen {
    card: Card,
    shown: framebuffer::Handle,
    size: (i32, i32),
    /// In thousandths of a hertz.
    rate: i32,
    renderer: PixmanRenderer,
    picture: Image<'static, 'static>,
    tracker: OutputDamageTracker,
}

impl Screen {
    pub fn open() -> Result<Screen, Box<dyn Error>> {
        const PATH: &str = "/dev/dri/card0";
        let card = Card(OpenOptions::new().read(true).write(true).open(PATH).map_err(|error| format!("{PATH}: {error}"))?);
        let resources = card.resource_handles()?;
        let connector = resources.connectors().iter().filter_map(|connector| card.get_connector(*connector, false).ok())
            .find(|connector| connector.state() == connector::State::Connected && !connector.modes().is_empty()).ok_or("no monitor is connected")?;
        let mode = connector.modes().iter().find(|mode| mode.mode_type().contains(ModeTypeFlags::PREFERRED)).unwrap_or(&connector.modes()[0]);
        let encoder = connector.current_encoder().or(connector.encoders().first().copied()).ok_or("the monitor has no encoder")?;
        let encoder = card.get_encoder(encoder)?;
        let crtc = encoder.crtc().or(resources.filter_crtcs(encoder.possible_crtcs()).first().copied()).ok_or("nothing can drive the monitor")?;

        let (width, height) = mode.size();
        let buffer = card.create_dumb_buffer((width.into(), height.into()), DrmFourcc::Xrgb8888, 32)?;
        let shown = card.add_framebuffer(&buffer, 24, 32)?;
        let pitch = buffer.pitch() as usize;
        // The picture is used until the program ends, so its memory is never given back.
        let buffer: &'static mut DumbBuffer = Box::leak(Box::new(buffer));
        let pixels: &'static mut DumbMapping<'static> = Box::leak(Box::new(Card(card.0.try_clone()?).map_dumb_buffer(buffer)?));
        pixels.fill(0);
        // SAFETY: the memory stays, has this size, and is used by nothing else.
        let picture = unsafe { Image::from_raw_mut(FormatCode::X8R8G8B8, width.into(), height.into(), pixels.as_mut_ptr().cast(), pitch, false) }
            .map_err(|_| "the picture cannot be drawn into")?;
        card.set_crtc(crtc, Some(shown), (0, 0), &[connector.handle()], Some(*mode))?;
        let size = (i32::from(width), i32::from(height));
        println!("The screen has {width} by {height} pixels");
        Ok(Screen {
            card, shown, size, rate: mode.vrefresh() as i32 * 1000, renderer: PixmanRenderer::new()?, picture,
            tracker: OutputDamageTracker::new(size, 1.0, Transform::Normal),
        })
    }

    pub fn size(&self) -> (i32, i32) {
        self.size
    }

    pub fn rate(&self) -> i32 {
        self.rate
    }

    /// Show what the desktop looks like now.
    pub fn draw(&mut self, desktop: &mut Desktop) -> Result<(), Box<dyn Error>> {
        let elements = desktop.elements(&mut self.renderer)?;
        let mut target = self.renderer.bind(&mut self.picture)?;
        // The picture has everything but the newest changes.
        let result = self.tracker.render_output(&mut self.renderer, &mut target, 1, &elements, desktop::background())
            .map_err(|error| error.to_string())?;
        let changes: Vec<ClipRect> = result.damage.into_iter().flatten().map(|part| {
            let end = part.loc + part.size;
            ClipRect::new(part.loc.x as u16, part.loc.y as u16, end.x as u16, end.y as u16)
        }).collect();
        if !changes.is_empty() {
            self.card.dirty_framebuffer(self.shown, &changes)?;
        }
        Ok(())
    }
}
