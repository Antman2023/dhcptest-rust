#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::CString;
    use std::mem::size_of;
    use std::net::Ipv4Addr;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::raw::{c_char, c_int, c_uint};
    use std::sync::atomic::{AtomicU16, Ordering};

    const AF_PACKET: c_int = 17;
    const SOCK_RAW: c_int = 3;
    const ETH_P_IP: u16 = 0x0800;

    type SockLen = u32;

    #[repr(C)]
    struct SockAddr {
        sa_family: u16,
        sa_data: [u8; 14],
    }

    #[repr(C)]
    struct SockAddrLl {
        sll_family: u16,
        sll_protocol: u16,
        sll_ifindex: c_int,
        sll_hatype: u16,
        sll_pkttype: u8,
        sll_halen: u8,
        sll_addr: [u8; 8],
    }

    unsafe extern "C" {
        fn if_nametoindex(ifname: *const c_char) -> c_uint;
        fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
        fn sendto(
            socket: c_int,
            buffer: *const c_void,
            length: usize,
            flags: c_int,
            dest_addr: *const SockAddr,
            addrlen: SockLen,
        ) -> isize;
    }

    static IP_ID: AtomicU16 = AtomicU16::new(0);

    pub struct RawSender {
        fd: OwnedFd,
        ifindex: c_int,
        client_port: u16,
        server_port: u16,
    }

    impl RawSender {
        pub fn new(iface: &str, client_port: u16, server_port: u16) -> Result<Self, String> {
            let iface = CString::new(iface).map_err(|_| "Interface name contains NUL byte".to_string())?;
            let ifindex = unsafe { if_nametoindex(iface.as_ptr()) };
            if ifindex == 0 {
                return Err(format!("Unknown interface: {iface:?}"));
            }

            let fd = unsafe { socket(AF_PACKET, SOCK_RAW, i32::from(ETH_P_IP.to_be())) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }

            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            Ok(Self {
                fd,
                ifindex: ifindex as c_int,
                client_port,
                server_port,
            })
        }

        pub fn send_packet(
            &self,
            target_ip: Ipv4Addr,
            mac: &[u8],
            payload: &[u8],
        ) -> Result<(), String> {
            if mac.len() != 6 {
                return Err("Raw sockets require a 6-byte MAC address".to_string());
            }

            let frame = build_frame(target_ip, self.client_port, self.server_port, mac, payload);

            let mut addr = SockAddrLl {
                sll_family: AF_PACKET as u16,
                sll_protocol: ETH_P_IP.to_be(),
                sll_ifindex: self.ifindex,
                sll_hatype: 0,
                sll_pkttype: 0,
                sll_halen: 6,
                sll_addr: [0; 8],
            };
            addr.sll_addr[..6].fill(0xFF);

            let sent = unsafe {
                sendto(
                    self.fd.as_raw_fd(),
                    frame.as_ptr().cast(),
                    frame.len(),
                    0,
                    (&addr as *const SockAddrLl).cast(),
                    size_of::<SockAddrLl>() as SockLen,
                )
            };

            if sent < 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
            if sent as usize != frame.len() {
                return Err(format!("Sent only {sent}/{} bytes", frame.len()));
            }
            Ok(())
        }
    }

    fn build_frame(
        target_ip: Ipv4Addr,
        client_port: u16,
        server_port: u16,
        mac: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let ip_len = 20 + udp_len;
        let mut frame = Vec::with_capacity(14 + ip_len);

        frame.extend_from_slice(&[0xFF; 6]);
        frame.extend_from_slice(mac);
        frame.extend_from_slice(&ETH_P_IP.to_be_bytes());

        let mut ip_header = [0u8; 20];
        ip_header[0] = 0x45;
        ip_header[1] = 0;
        ip_header[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
        let packet_id = IP_ID.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        ip_header[4..6].copy_from_slice(&packet_id.to_be_bytes());
        ip_header[6..8].copy_from_slice(&0u16.to_be_bytes());
        ip_header[8] = 64;
        ip_header[9] = 17;
        ip_header[10..12].copy_from_slice(&0u16.to_be_bytes());
        ip_header[12..16].copy_from_slice(&Ipv4Addr::UNSPECIFIED.octets());
        ip_header[16..20].copy_from_slice(&target_ip.octets());
        let ip_checksum = checksum(&ip_header);
        ip_header[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
        frame.extend_from_slice(&ip_header);

        let mut udp_header = [0u8; 8];
        udp_header[0..2].copy_from_slice(&client_port.to_be_bytes());
        udp_header[2..4].copy_from_slice(&server_port.to_be_bytes());
        udp_header[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        udp_header[6..8].copy_from_slice(&0u16.to_be_bytes());

        let udp_checksum = udp_checksum(
            Ipv4Addr::UNSPECIFIED,
            target_ip,
            &udp_header,
            payload,
        );
        udp_header[6..8].copy_from_slice(&udp_checksum.to_be_bytes());

        frame.extend_from_slice(&udp_header);
        frame.extend_from_slice(payload);
        frame
    }

    fn checksum(data: &[u8]) -> u16 {
        let mut sum = 0u32;
        for chunk in data.chunks(2) {
            let word = if chunk.len() == 2 {
                u16::from_be_bytes([chunk[0], chunk[1]]) as u32
            } else {
                (u32::from(chunk[0])) << 8
            };
            sum = sum.wrapping_add(word);
            while sum > 0xFFFF {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
        }
        let result = !(sum as u16);
        if result == 0 { 0xFFFF } else { result }
    }

    fn udp_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp_header: &[u8; 8], payload: &[u8]) -> u16 {
        let mut pseudo = Vec::with_capacity(12 + udp_header.len() + payload.len() + 1);
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.push(0);
        pseudo.push(17);
        pseudo.extend_from_slice(&udp_header[4..6]);
        pseudo.extend_from_slice(udp_header);
        pseudo.extend_from_slice(payload);
        if pseudo.len() % 2 != 0 {
            pseudo.push(0);
        }
        checksum(&pseudo)
    }
}

#[cfg(not(target_os = "linux"))]
mod linux {
    use std::net::Ipv4Addr;

    pub struct RawSender;

    impl RawSender {
        pub fn new(_iface: &str, _client_port: u16, _server_port: u16) -> Result<Self, String> {
            Err("Raw sockets are not supported on this platform.".to_string())
        }

        pub fn send_packet(
            &self,
            _target_ip: Ipv4Addr,
            _mac: &[u8],
            _payload: &[u8],
        ) -> Result<(), String> {
            Err("Raw sockets are not supported on this platform.".to_string())
        }
    }
}

pub use linux::RawSender;
