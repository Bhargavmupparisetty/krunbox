//! Native Linux `AF_VSOCK` listener/stream over `libc` (musl-friendly, zero external crates).

#[cfg(target_os = "linux")]
mod linux_vsock {
    use std::io::{self, Read, Write};
    use std::mem::{self, MaybeUninit};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    /// `AF_VSOCK` address family on Linux.
    const AF_VSOCK: libc::c_int = 40;
    /// Bind to any guest Context ID.
    const VMADDR_CID_ANY: u32 = u32::MAX;

    /// Host Context ID (`VMADDR_CID_HOST = 2`).
    const VMADDR_CID_HOST: u32 = 2;

    /// Linux `struct sockaddr_vm` (`<linux/vm_sockets.h>`).
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockAddrVm {
        svm_family: libc::sa_family_t,
        svm_reserved1: u16,
        svm_port: u32,
        svm_cid: u32,
        svm_flags: u8,
        svm_zero: [u8; 3],
    }

    pub struct VsockListener {
        fd: OwnedFd,
        port: u32,
    }

    pub struct VsockStream {
        fd: OwnedFd,
    }

    impl VsockListener {
        pub fn bind(port: u32) -> io::Result<Self> {
            let raw = unsafe {
                libc::socket(AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
            };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };

            let addr = SockAddrVm {
                svm_family: AF_VSOCK as libc::sa_family_t,
                svm_reserved1: 0,
                svm_port: port,
                svm_cid: VMADDR_CID_ANY,
                svm_flags: 0,
                svm_zero: [0u8; 3],
            };

            let bind_rc = unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&addr as *const SockAddrVm).cast::<libc::sockaddr>(),
                    mem::size_of::<SockAddrVm>() as libc::socklen_t,
                )
            };
            if bind_rc < 0 {
                return Err(io::Error::last_os_error());
            }

            let listen_rc = unsafe { libc::listen(fd.as_raw_fd(), 16) };
            if listen_rc < 0 {
                return Err(io::Error::last_os_error());
            }

            Ok(Self { fd, port })
        }

        pub fn port(&self) -> u32 {
            self.port
        }

        pub fn accept(&self) -> io::Result<VsockStream> {
            loop {
                let mut peer = MaybeUninit::<SockAddrVm>::zeroed();
                let mut peer_len = mem::size_of::<SockAddrVm>() as libc::socklen_t;
                let client_fd = unsafe {
                    libc::accept4(
                        self.fd.as_raw_fd(),
                        peer.as_mut_ptr().cast::<libc::sockaddr>(),
                        &mut peer_len,
                        libc::SOCK_CLOEXEC,
                    )
                };
                if client_fd < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                return Ok(VsockStream {
                    fd: unsafe { OwnedFd::from_raw_fd(client_fd) },
                });
            }
        }
    }

    impl VsockStream {
        /// Connect from inside the guest to a host-side `AF_VSOCK` port (`VMADDR_CID_HOST = 2`).
        pub fn connect_host(port: u32) -> io::Result<Self> {
            let raw = unsafe {
                libc::socket(AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
            };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };

            let addr = SockAddrVm {
                svm_family: AF_VSOCK as libc::sa_family_t,
                svm_reserved1: 0,
                svm_port: port,
                svm_cid: VMADDR_CID_HOST,
                svm_flags: 0,
                svm_zero: [0u8; 3],
            };

            let rc = unsafe {
                libc::connect(
                    fd.as_raw_fd(),
                    (&addr as *const SockAddrVm).cast::<libc::sockaddr>(),
                    mem::size_of::<SockAddrVm>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }

            Ok(Self { fd })
        }
    }

    impl AsRawFd for VsockStream {
        fn as_raw_fd(&self) -> RawFd {
            self.fd.as_raw_fd()
        }
    }

    impl Read for VsockStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                let n = unsafe {
                    libc::read(
                        self.fd.as_raw_fd(),
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                return Ok(n as usize);
            }
        }
    }

    impl Write for VsockStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            loop {
                let n = unsafe {
                    libc::write(
                        self.fd.as_raw_fd(),
                        buf.as_ptr().cast::<libc::c_void>(),
                        buf.len(),
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                return Ok(n as usize);
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_vsock::{VsockListener, VsockStream};
