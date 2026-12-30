//! Small stdio adapter for one trusted, pinned workspace. No framing or retries
//! after delivery. A private listening socket is passed to the broker as fd 0.
use std::{
    env, fs,
    io::{self, ErrorKind, Write},
    net::Shutdown,
    os::{
        fd::OwnedFd,
        unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
            net::{UnixListener, UnixStream},
            process::CommandExt,
        },
    },
    path::Path,
    process::{Command, Stdio},
    thread,
};

fn connect(dir: &Path) -> io::Result<UnixStream> {
    let path = dir.join("io");
    let lock = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(dir.join("lock"))?;
    lock.lock()?;
    match UnixStream::connect(&path) {
        Ok(stream) => return Ok(stream),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => fs::remove_file(&path)?,
        Err(e) if e.kind() == ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let socket = UnixListener::bind(&path)?;
    // Queue the first client before handing the listener to Node.
    let stream = UnixStream::connect(&path)?;
    Command::new(env::args_os().nth(2).unwrap())
        .arg(env::args_os().nth(3).unwrap())
        .arg("--broker")
        .process_group(0)
        .stdin(Stdio::from(OwnedFd::from(socket)))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(stream)
}

fn current_uid() -> u32 {
    unsafe extern "C" {
        fn getuid() -> u32;
    }
    // getuid has no arguments or failure mode.
    unsafe { getuid() }
}

fn main() -> io::Result<()> {
    let arg = env::args_os()
        .nth(1)
        .ok_or_else(|| io::Error::other("Use the devops-mcp launcher"))?;
    let dir = Path::new(&arg);
    if let Err(e) = fs::DirBuilder::new().mode(0o700).create(dir) {
        if e.kind() != ErrorKind::AlreadyExists {
            return Err(e);
        }
    }
    let meta = dir.symlink_metadata()?;
    if !meta.is_dir() || meta.mode() & 0o077 != 0 || meta.uid() != current_uid() {
        return Err(io::Error::other("Unsafe broker socket directory"));
    }
    let mut reader = connect(dir)?;
    let mut writer = reader.try_clone()?;
    thread::spawn(move || {
        let _ = io::copy(&mut io::stdin().lock(), &mut writer);
        let _ = writer.shutdown(Shutdown::Write);
    });
    let mut stdout = io::stdout().lock();
    io::copy(&mut reader, &mut stdout)?;
    stdout.flush()
}
