use std::{io, sync::Mutex, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::{Instant, sleep_until},
};

const HALF_CLOSE_IDLE: Duration = Duration::from_secs(10);

struct Progress {
    last: Instant,
    bytes: [u64; 2],
}
pub struct Summary {
    pub reason: String,
    pub sent: u64,
    pub received: u64,
    pub elapsed: Duration,
}

async fn pipe(
    mut input: impl AsyncRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
    progress: &Mutex<Progress>,
    direction: usize,
) -> io::Result<()> {
    let mut buffer = vec![0; 32 * 1024];
    loop {
        let n = input.read(&mut buffer).await?;
        if n == 0 {
            return output.shutdown().await;
        }
        let mut remaining = &buffer[..n];
        while !remaining.is_empty() {
            let wrote = output.write(remaining).await?;
            if wrote == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            remaining = &remaining[wrote..];
            let mut p = progress.lock().unwrap();
            p.last = Instant::now();
            p.bytes[direction] += wrote as u64;
        }
    }
}
async fn idle(progress: &Mutex<Progress>, period: Duration) {
    loop {
        let deadline = progress.lock().unwrap().last + period;
        if deadline <= Instant::now() {
            return;
        }
        sleep_until(deadline).await;
    }
}
pub async fn relay(
    client: impl AsyncRead + AsyncWrite + Unpin,
    upstream: impl AsyncRead + AsyncWrite + Unpin,
    limit: Duration,
) -> Summary {
    let start = Instant::now();
    let progress = Mutex::new(Progress {
        last: start,
        bytes: [0; 2],
    });
    let (cr, cw) = tokio::io::split(client);
    let (sr, sw) = tokio::io::split(upstream);
    let upload = pipe(cr, sw, &progress, 0);
    let download = pipe(sr, cw, &progress, 1);
    tokio::pin!(upload, download);
    let first = tokio::select! {
        r=&mut upload=>Some((r,0)),
        r=&mut download=>Some((r,1)),
        ()=idle(&progress,limit)=>None,
    };
    let reason = match first {
        None => "idle timeout".into(),
        Some((Err(e), d)) => format!("{} error: {e}", ["upload", "download"][d]),
        Some((Ok(()), d)) => {
            progress.lock().unwrap().last = Instant::now();
            let remaining = async { if d == 0 { download.await } else { upload.await } };
            tokio::select! {
                r=remaining=>match r {Ok(())=>"EOF".into(),Err(e)=>format!("{} error: {e}",["download","upload"][d])},
                ()=idle(&progress,HALF_CLOSE_IDLE.min(limit))=>"idle after half-close".into(),
            }
        }
    };
    let bytes = progress.lock().unwrap().bytes;
    Summary {
        reason,
        sent: bytes[0],
        received: bytes[1],
        elapsed: start.elapsed(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;
    #[tokio::test]
    async fn kernel_timeout_ends_the_pipe_immediately() {
        struct TimedOut;
        impl AsyncRead for TimedOut {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                _: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                std::task::Poll::Ready(Err(io::Error::from_raw_os_error(libc::ETIMEDOUT)))
            }
        }
        let progress = Mutex::new(Progress {
            last: Instant::now(),
            bytes: [0; 2],
        });
        let err = pipe(TimedOut, tokio::io::sink(), &progress, 0)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(progress.lock().unwrap().bytes, [0; 2]);
    }
    #[tokio::test(start_paused = true)]
    async fn active_half_closed_reply_outlives_grace() {
        let (mut client, c) = duplex(64);
        let (s, mut server) = duplex(64);
        let t = tokio::spawn(relay(c, s, Duration::from_secs(300)));
        client.shutdown().await.unwrap();
        assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_secs(4)).await;
            server.write_all(b"x").await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), b'x');
        }
        let summary = t.await.unwrap();
        assert_eq!(summary.received, 5);
        assert_eq!(summary.reason, "idle after half-close");
    }
    #[tokio::test(start_paused = true)]
    async fn shared_idle_timer_survives_one_way_activity() {
        let (mut client, c) = duplex(64);
        let (s, mut server) = duplex(64);
        let t = tokio::spawn(relay(c, s, Duration::from_secs(5)));
        for _ in 0..6 {
            tokio::time::sleep(Duration::from_secs(3)).await;
            client.write_all(b"x").await.unwrap();
            server.read_u8().await.unwrap();
        }
        assert_eq!(t.await.unwrap().reason, "idle timeout");
    }
}
