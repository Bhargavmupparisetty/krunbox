//! Lightweight guest-side UDP DNS proxy on `127.0.0.1:53`.
//!
//! Forwards DNS queries from any guest program (`apk`, `pip`, `npm`, `curl`, `python3`,
//! `node`, `chromium`) over `AF_VSOCK` port `5001` to the host `HostDnsServer`, which
//! resolves names via the host OS while filtering out private LAN/loopback IPs.

#[cfg(target_os = "linux")]
pub fn spawn_dns_proxy(vsock_dns_port: u32) {
    use std::fs;
    use std::io::{Read, Write};
    use std::net::UdpSocket;
    use std::thread;

    use crate::vsock::VsockStream;

    let socket = match UdpSocket::bind("127.0.0.1:53") {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[krunbox-guest] dns proxy bind 127.0.0.1:53 skipped: {}", e);
            return;
        }
    };

    // Point guest libc / c-ares / chromium resolvers at our local vsock DNS forwarder.
    let _ = fs::write("/etc/resolv.conf", "nameserver 127.0.0.1\n");

    thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf) else {
                continue;
            };
            if n < 12 {
                continue;
            }
            let query = buf[..n].to_vec();
            let Ok(reply_sock) = socket.try_clone() else {
                continue;
            };
            thread::spawn(move || {
                if let Ok(mut vsock) = VsockStream::connect_host(vsock_dns_port) {
                    let qlen = (query.len() as u16).to_be_bytes();
                    if vsock.write_all(&qlen).is_ok()
                        && vsock.write_all(&query).is_ok()
                        && vsock.flush().is_ok()
                    {
                        let mut rlen_buf = [0u8; 2];
                        if vsock.read_exact(&mut rlen_buf).is_ok() {
                            let rlen = u16::from_be_bytes(rlen_buf) as usize;
                            if (12..=4096).contains(&rlen) {
                                let mut resp = vec![0u8; rlen];
                                if vsock.read_exact(&mut resp).is_ok() {
                                    let _ = reply_sock.send_to(&resp, peer);
                                }
                            }
                        }
                    }
                }
            });
        }
    });
}

#[cfg(not(target_os = "linux"))]
pub fn spawn_dns_proxy(_vsock_dns_port: u32) {}
