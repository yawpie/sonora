//! A separate bounded ring keeps network I/O and allocation off the audio callback.
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use super::feed::{self, Feed, Heard, Listener};

#[derive(Clone, Default)]
pub(super) struct Output(Arc<Mutex<Option<Port>>>);

struct Port {
    listener: Arc<Mutex<Listener>>,
    generation: Arc<AtomicUsize>,
}

pub(crate) struct Writer {
    feed: Feed,
    generation: Arc<AtomicUsize>,
    seen: usize,
}

pub struct PcmReader {
    listener: Arc<Mutex<Listener>>,
    generation: Arc<AtomicUsize>,
    id: usize,
    rate: u32,
}

impl Output {
    pub(super) fn attach(&self) -> Writer {
        let (feed, listener) = feed::channel(super::RING_CAPACITY);
        let generation = Arc::new(AtomicUsize::new(0));
        *self.0.lock().unwrap() = Some(Port {
            listener: Arc::new(Mutex::new(listener)),
            generation: generation.clone(),
        });
        Writer {
            feed,
            generation,
            seen: 0,
        }
    }

    pub(super) fn subscribe(&self) -> Option<PcmReader> {
        let guard = self.0.lock().ok()?;
        let port = guard.as_ref()?;
        let mut listener = port.listener.lock().ok()?;
        if listener.abandoned() {
            return None;
        }
        // Even generations are off. A reconnect supersedes any slow reader.
        let id = (port.generation.load(Ordering::Relaxed) | 1).wrapping_add(2);
        listener.forget();
        port.generation.store(id, Ordering::Release);
        Some(PcmReader {
            listener: port.listener.clone(),
            generation: port.generation.clone(),
            id,
            rate: 0,
        })
    }
}

impl Writer {
    pub(crate) fn format(&mut self, rate: u32, channels: u16) {
        self.feed.format(rate, channels);
    }

    pub(crate) fn push(&mut self, channel: u16, sample: f32) {
        if channel == 0 {
            let id = self.generation.load(Ordering::Acquire);
            if id != self.seen {
                self.feed.reannounce();
                self.seen = id;
            }
        }
        if self.seen & 1 != 0 {
            self.feed.push(channel, sample);
        }
    }
}

impl Drop for PcmReader {
    fn drop(&mut self) {
        let _ = self.generation.compare_exchange(
            self.id,
            self.id & !1,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }
}

impl PcmReader {
    /// Stereo signed 16-bit little endian. A format change needs a new WAV header.
    pub fn read(&mut self) -> Option<(u32, Vec<u8>)> {
        let mut listener = self.listener.lock().ok()?;
        if self.generation.load(Ordering::Acquire) != self.id || listener.abandoned() {
            return None;
        }
        let mut bytes = Vec::new();
        while bytes.len() < 8192 {
            match listener.next() {
                Some(Heard::Format(layout)) => {
                    if self.rate != 0 && self.rate != layout.rate {
                        return None;
                    }
                    self.rate = layout.rate;
                }
                Some(Heard::Frame(frame)) => {
                    for sample in [frame[0], *frame.get(1).unwrap_or(&frame[0])] {
                        bytes.extend_from_slice(&((sample * 32768.) as i16).to_le_bytes());
                    }
                }
                None => break,
            }
        }
        Some((self.rate, bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnect_discards_stale_audio_and_announces_format() {
        let output = Output::default();
        let mut writer = output.attach();
        writer.format(44100, 1);
        let mut first = output.subscribe().unwrap();
        writer.push(0, 0.5);
        let mut second = output.subscribe().unwrap();
        assert!(first.read().is_none());
        drop(first);
        writer.push(0, -1.);
        assert_eq!(second.read(), Some((44100, vec![0, 128, 0, 128])));
        writer.format(48000, 2);
        writer.push(0, 1.);
        writer.push(1, 0.);
        assert!(second.read().is_none());
    }
}
