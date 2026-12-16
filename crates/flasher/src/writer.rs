use anyhow::{Result, anyhow};
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;
use std::sync::mpsc::{self, SyncSender};
use std::thread::{self, JoinHandle};

const CHUNK_SIZE: usize = 1024 * 1024;
const QUEUE_DEPTH: usize = 16;

pub struct ThreadedWriter {
    tx: Option<SyncSender<Vec<u8>>>,
    handle: Option<JoinHandle<Result<()>>>,
    buf: Vec<u8>,
}

impl ThreadedWriter {
    pub fn open(path: &Path) -> Result<Self> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(QUEUE_DEPTH);
        let handle = thread::spawn(move || -> Result<()> {
            for chunk in rx {
                file.write_all(&chunk)?;
            }
            file.sync_all()?;
            Ok(())
        });
        Ok(Self {
            tx: Some(tx),
            handle: Some(handle),
            buf: Vec::with_capacity(CHUNK_SIZE),
        })
    }

    fn flush_chunk(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = std::mem::replace(&mut self.buf, Vec::with_capacity(CHUNK_SIZE));
        if let Some(tx) = &self.tx {
            tx.send(chunk)
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "writer thread exited"))?;
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<()> {
        self.flush_chunk()?;
        self.tx.take();
        if let Some(handle) = self.handle.take() {
            handle
                .join()
                .map_err(|_| anyhow!("writer thread panicked"))??;
        }
        Ok(())
    }
}

impl Write for ThreadedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut off = 0;
        while off < data.len() {
            let n = (CHUNK_SIZE - self.buf.len()).min(data.len() - off);
            self.buf.extend_from_slice(&data[off..off + n]);
            off += n;
            if self.buf.len() >= CHUNK_SIZE {
                self.flush_chunk()?;
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_chunk()
    }
}
