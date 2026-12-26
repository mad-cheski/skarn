use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, BufWriter, ErrorKind, Write},
    net::SocketAddr,
    os::unix::fs::{OpenOptionsExt, fchown},
    path::Path,
    time::Duration,
};

use crate::firewall::{CAPTURE_BYTES, FlowKey, Packet, protocol_name};

/// Identifies a pcap file with nanosecond timestamps.
const NANOSECOND_MAGIC: u32 = 0xa1b2_3c4d;
const LINKTYPE_ETHERNET: u32 = 1;
const MAX_NAMES: u32 = 1000;

/// Saves packet headers to a new file in `directory` and returns its name.
///
/// `clock_offset` is the wall-clock time at which `CLOCK_MONOTONIC` was zero.
pub(crate) fn save<'a>(
    directory: &Path,
    flow: FlowKey,
    packets: impl Iterator<Item = &'a Packet>,
    clock_offset: Duration,
) -> io::Result<String> {
    let (name, file) = create(directory, flow)?;
    let result = give_to_sudo_user(&file).and_then(|()| {
        let mut output = BufWriter::new(file);
        write(&mut output, packets, clock_offset)?;
        output.flush()
    });
    if let Err(error) = result {
        // An incomplete capture would look like a valid one.
        let _ = fs::remove_file(directory.join(&name));
        return Err(error);
    }
    Ok(name)
}

/// Never replaces a file or follows a link, because Skarn usually runs as root.
fn create(directory: &Path, flow: FlowKey) -> io::Result<(String, File)> {
    // Colons are not valid in file names on every system.
    let endpoint =
        |address: SocketAddr| format!("{}_{}", address.ip(), address.port()).replace(':', "-");
    let base = format!(
        "skarn-{}-{}-{}",
        protocol_name(flow.protocol).to_lowercase(),
        endpoint(flow.source),
        endpoint(flow.destination)
    );
    for number in 1..=MAX_NAMES {
        let name = match number {
            1 => format!("{base}.pcap"),
            _ => format!("{base}-{number}.pcap"),
        };
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(directory.join(&name))
        {
            Ok(file) => return Ok((name, file)),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        ErrorKind::AlreadyExists,
        "too many captures of this flow in the directory",
    ))
}

/// Under sudo, the person who ran the command should be able to open the file.
fn give_to_sudo_user(file: &File) -> io::Result<()> {
    let id = |name| env::var(name).ok()?.parse::<u32>().ok();
    match (id("SUDO_UID"), id("SUDO_GID")) {
        (Some(user), Some(group)) if nix::unistd::geteuid().is_root() => {
            fchown(file, Some(user), Some(group))
        }
        _ => Ok(()),
    }
}

fn write<'a>(
    output: &mut impl Write,
    packets: impl Iterator<Item = &'a Packet>,
    clock_offset: Duration,
) -> io::Result<()> {
    output.write_all(&NANOSECOND_MAGIC.to_le_bytes())?;
    output.write_all(&2u16.to_le_bytes())?;
    output.write_all(&4u16.to_le_bytes())?;
    // The time zone and accuracy fields are always zero.
    output.write_all(&[0; 8])?;
    output.write_all(&(CAPTURE_BYTES as u32).to_le_bytes())?;
    output.write_all(&LINKTYPE_ETHERNET.to_le_bytes())?;

    for packet in packets {
        let time = clock_offset + packet.timestamp;
        let headers = packet.headers();
        for field in [
            time.as_secs() as u32,
            time.subsec_nanos(),
            headers.len() as u32,
            packet.length,
        ] {
            output.write_all(&field.to_le_bytes())?;
        }
        output.write_all(headers)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;
    use crate::firewall::sample_packet;

    #[test]
    fn writes_headers_with_the_original_length_and_wall_clock_time() {
        let packet = sample_packet(Duration::new(5, 999_999_999), 1000);
        let mut output = Vec::new();
        write(
            &mut output,
            [packet, packet].iter(),
            Duration::new(1_700_000_000, 2),
        )
        .unwrap();

        let words: Vec<_> = output[..40]
            .chunks(4)
            .map(|word| u32::from_le_bytes(word.try_into().unwrap()))
            .collect();
        assert_eq!(
            words,
            [
                0xa1b2_3c4d,
                0x0004_0002,
                0,
                0,
                134,
                1,
                1_700_000_006,
                1,
                54,
                1054
            ]
        );
        assert_eq!(&output[40..94], packet.headers());
        assert_eq!(output.len(), 24 + 2 * (16 + 54));
    }

    #[test]
    fn saves_private_files_without_replacing_existing_paths() {
        let directory = env::temp_dir().join(format!("skarn-pcap-test-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let flow = FlowKey {
            source: "192.0.2.2:40000".parse().unwrap(),
            destination: "192.0.2.1:443".parse().unwrap(),
            protocol: 6,
        };
        let packet = sample_packet(Duration::ZERO, 0);
        let ipv6 = FlowKey {
            source: "[2001:db8::2]:40000".parse().unwrap(),
            destination: "[2001:db8::1]:443".parse().unwrap(),
            protocol: 17,
        };
        assert_eq!(
            save(&directory, ipv6, [packet].iter(), Duration::ZERO).unwrap(),
            "skarn-udp-2001-db8--2_40000-2001-db8--1_443.pcap"
        );
        let save = || save(&directory, flow, [packet].iter(), Duration::ZERO);

        let first = save().unwrap();
        assert_eq!(first, "skarn-tcp-192.0.2.2_40000-192.0.2.1_443.pcap");
        let second = directory.join("skarn-tcp-192.0.2.2_40000-192.0.2.1_443-2.pcap");
        let target = directory.join("target");
        symlink(&target, &second).unwrap();
        assert_eq!(
            save().unwrap(),
            "skarn-tcp-192.0.2.2_40000-192.0.2.1_443-3.pcap"
        );
        assert!(!target.exists());

        let metadata = fs::metadata(directory.join(first)).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(metadata.len(), 24 + 16 + 54);
        fs::remove_dir_all(&directory).unwrap();
        assert!(save().is_err());
    }
}
