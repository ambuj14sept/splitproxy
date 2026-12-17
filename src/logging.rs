use anyhow::Result;
use chrono::Local;
use log::{LevelFilter, Log, Metadata, Record};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, SystemTime},
};

const PERIOD: Duration = Duration::from_secs(600);
pub const BACKUPS: usize = 6;

pub fn backup(path: &Path, n: usize) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{n}"));
    name.into()
}

struct FileLog {
    path: PathBuf,
    file: File,
    period_start: SystemTime,
}
impl FileLog {
    fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let period_start = file.metadata()?.modified()?;
        Ok(Self {
            file,
            path: path.into(),
            period_start,
        })
    }
    fn write(&mut self, line: &str) -> io::Result<()> {
        if self.period_start.elapsed().unwrap_or_default() >= PERIOD {
            for n in (1..BACKUPS).rev() {
                match fs::rename(backup(&self.path, n), backup(&self.path, n + 1)) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    result => result?,
                }
            }
            fs::rename(&self.path, backup(&self.path, 1))?;
            *self = Self::open(&self.path)?;
        }
        self.file.write_all(line.as_bytes())
    }
}
struct Logger(Option<Mutex<FileLog>>);
impl Log for Logger {
    fn enabled(&self, m: &Metadata) -> bool {
        m.target().starts_with("splitproxy") && m.level() <= log::max_level()
    }
    fn log(&self, r: &Record) {
        if !self.enabled(r.metadata()) {
            return;
        }
        let line = format!(
            "{} {} {}\n",
            Local::now().format("%Y-%m-%d %H:%M:%S"),
            r.level(),
            r.args()
        );
        if let Some(file) = &self.0
            && file.lock().unwrap().write(&line).is_ok()
        {
            return;
        }
        let _ = io::stderr().write_all(line.as_bytes());
    }
    fn flush(&self) {}
}
pub fn init(path: &str, level: LevelFilter) -> Result<()> {
    let file = if path.is_empty() {
        None
    } else {
        Some(Mutex::new(FileLog::open(Path::new(path))?))
    };
    log::set_boxed_logger(Box::new(Logger(file)))?;
    log::set_max_level(level);
    Ok(())
}
