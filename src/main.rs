mod platform;

use dhcproto::v4::{self, DhcpOption, Flags, Message, MessageType, OptionCode, UnknownOption};
use dhcproto::{Decodable, Decoder, Encodable, Encoder};
use platform::RawSender;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::env;
use std::io::{self, BufRead, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

const SERVER_PORT: u16 = 67;
const CLIENT_PORT: u16 = 68;
const TARGET_BROADCAST: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 255);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OptionFormat {
    Unknown,
    Special,
    Str,
    Ip,
    Hex,
    Boolean,
    U8,
    U16,
    U32,
    Time,
    DhcpMessageType,
    DhcpOptionType,
    NetbiosNodeType,
    RelayAgent,
    VendorSpecificInformation,
    ClasslessStaticRoute,
    ClientIdentifier,
    ZeroLength,
}

#[derive(Clone, Copy)]
struct OptionSpec {
    code: u8,
    name: &'static str,
    format: OptionFormat,
}

const OPTION_SPECS: &[OptionSpec] = &[
    OptionSpec { code: 0, name: "Pad Option", format: OptionFormat::Special },
    OptionSpec { code: 1, name: "Subnet Mask", format: OptionFormat::Ip },
    OptionSpec { code: 2, name: "Time Offset", format: OptionFormat::Time },
    OptionSpec { code: 3, name: "Router Option", format: OptionFormat::Ip },
    OptionSpec { code: 4, name: "Time Server Option", format: OptionFormat::Ip },
    OptionSpec { code: 5, name: "Name Server Option", format: OptionFormat::Ip },
    OptionSpec { code: 6, name: "Domain Name Server Option", format: OptionFormat::Ip },
    OptionSpec { code: 7, name: "Log Server Option", format: OptionFormat::Ip },
    OptionSpec { code: 8, name: "Cookie Server Option", format: OptionFormat::Ip },
    OptionSpec { code: 9, name: "LPR Server Option", format: OptionFormat::Ip },
    OptionSpec { code: 10, name: "Impress Server Option", format: OptionFormat::Ip },
    OptionSpec { code: 11, name: "Resource Location Server Option", format: OptionFormat::Ip },
    OptionSpec { code: 12, name: "Host Name Option", format: OptionFormat::Str },
    OptionSpec { code: 13, name: "Boot File Size Option", format: OptionFormat::U16 },
    OptionSpec { code: 14, name: "Merit Dump File", format: OptionFormat::Str },
    OptionSpec { code: 15, name: "Domain Name", format: OptionFormat::Str },
    OptionSpec { code: 16, name: "Swap Server", format: OptionFormat::Ip },
    OptionSpec { code: 17, name: "Root Path", format: OptionFormat::Str },
    OptionSpec { code: 18, name: "Extensions Path", format: OptionFormat::Str },
    OptionSpec { code: 19, name: "IP Forwarding Enable/Disable Option", format: OptionFormat::Boolean },
    OptionSpec { code: 20, name: "Non-Local Source Routing Enable/Disable Option", format: OptionFormat::Boolean },
    OptionSpec { code: 21, name: "Policy Filter Option", format: OptionFormat::Ip },
    OptionSpec { code: 22, name: "Maximum Datagram Reassembly Size", format: OptionFormat::U16 },
    OptionSpec { code: 23, name: "Default IP Time-to-live", format: OptionFormat::U8 },
    OptionSpec { code: 24, name: "Path MTU Aging Timeout Option", format: OptionFormat::U32 },
    OptionSpec { code: 25, name: "Path MTU Plateau Table Option", format: OptionFormat::U16 },
    OptionSpec { code: 26, name: "Interface MTU Option", format: OptionFormat::U16 },
    OptionSpec { code: 27, name: "All Subnets are Local Option", format: OptionFormat::Boolean },
    OptionSpec { code: 28, name: "Broadcast Address Option", format: OptionFormat::Ip },
    OptionSpec { code: 29, name: "Perform Mask Discovery Option", format: OptionFormat::Boolean },
    OptionSpec { code: 30, name: "Mask Supplier Option", format: OptionFormat::Boolean },
    OptionSpec { code: 31, name: "Perform Router Discovery Option", format: OptionFormat::Boolean },
    OptionSpec { code: 32, name: "Router Solicitation Address Option", format: OptionFormat::Ip },
    OptionSpec { code: 33, name: "Static Route Option", format: OptionFormat::Ip },
    OptionSpec { code: 34, name: "Trailer Encapsulation Option", format: OptionFormat::Boolean },
    OptionSpec { code: 35, name: "ARP Cache Timeout Option", format: OptionFormat::U32 },
    OptionSpec { code: 36, name: "Ethernet Encapsulation Option", format: OptionFormat::Boolean },
    OptionSpec { code: 37, name: "TCP Default TTL Option", format: OptionFormat::U8 },
    OptionSpec { code: 38, name: "TCP Keepalive Interval Option", format: OptionFormat::U32 },
    OptionSpec { code: 39, name: "TCP Keepalive Garbage Option", format: OptionFormat::Boolean },
    OptionSpec { code: 40, name: "Network Information Service Domain Option", format: OptionFormat::Str },
    OptionSpec { code: 41, name: "Network Information Servers Option", format: OptionFormat::Ip },
    OptionSpec { code: 42, name: "Network Time Protocol Servers Option", format: OptionFormat::Ip },
    OptionSpec { code: 43, name: "Vendor Specific Information", format: OptionFormat::VendorSpecificInformation },
    OptionSpec { code: 44, name: "NetBIOS over TCP/IP Name Server Option", format: OptionFormat::Ip },
    OptionSpec { code: 45, name: "NetBIOS over TCP/IP Datagram Distribution Server Option", format: OptionFormat::Ip },
    OptionSpec { code: 46, name: "NetBIOS over TCP/IP Node Type Option", format: OptionFormat::NetbiosNodeType },
    OptionSpec { code: 47, name: "NetBIOS over TCP/IP Scope Option", format: OptionFormat::Str },
    OptionSpec { code: 48, name: "X Window System Font Server Option", format: OptionFormat::Ip },
    OptionSpec { code: 49, name: "X Window System Display Manager Option", format: OptionFormat::Ip },
    OptionSpec { code: 50, name: "Requested IP Address", format: OptionFormat::Ip },
    OptionSpec { code: 51, name: "IP Address Lease Time", format: OptionFormat::Time },
    OptionSpec { code: 52, name: "Option Overload", format: OptionFormat::U8 },
    OptionSpec { code: 53, name: "DHCP Message Type", format: OptionFormat::DhcpMessageType },
    OptionSpec { code: 54, name: "Server Identifier", format: OptionFormat::Ip },
    OptionSpec { code: 55, name: "Parameter Request List", format: OptionFormat::DhcpOptionType },
    OptionSpec { code: 56, name: "Message", format: OptionFormat::Str },
    OptionSpec { code: 57, name: "Maximum DHCP Message Size", format: OptionFormat::U16 },
    OptionSpec { code: 58, name: "Renewal (T1) Time Value", format: OptionFormat::Time },
    OptionSpec { code: 59, name: "Rebinding (T2) Time Value", format: OptionFormat::Time },
    OptionSpec { code: 60, name: "Vendor class identifier", format: OptionFormat::Str },
    OptionSpec { code: 61, name: "Client-identifier", format: OptionFormat::ClientIdentifier },
    OptionSpec { code: 64, name: "Network Information Service+ Domain Option", format: OptionFormat::Str },
    OptionSpec { code: 65, name: "Network Information Service+ Servers Option", format: OptionFormat::Ip },
    OptionSpec { code: 66, name: "TFTP server name", format: OptionFormat::Str },
    OptionSpec { code: 67, name: "Bootfile name", format: OptionFormat::Str },
    OptionSpec { code: 68, name: "Mobile IP Home Agent option", format: OptionFormat::Ip },
    OptionSpec { code: 69, name: "Simple Mail Transport Protocol (SMTP) Server Option", format: OptionFormat::Ip },
    OptionSpec { code: 70, name: "Post Office Protocol (POP3) Server Option", format: OptionFormat::Ip },
    OptionSpec { code: 71, name: "Network News Transport Protocol (NNTP) Server Option", format: OptionFormat::Ip },
    OptionSpec { code: 72, name: "Default World Wide Web (WWW) Server Option", format: OptionFormat::Ip },
    OptionSpec { code: 73, name: "Default Finger Server Option", format: OptionFormat::Ip },
    OptionSpec { code: 74, name: "Default Internet Relay Chat (IRC) Server Option", format: OptionFormat::Ip },
    OptionSpec { code: 75, name: "StreetTalk Server Option", format: OptionFormat::Ip },
    OptionSpec { code: 76, name: "StreetTalk Directory Assistance (STDA) Server Option", format: OptionFormat::Ip },
    OptionSpec { code: 80, name: "Rapid Commit", format: OptionFormat::ZeroLength },
    OptionSpec { code: 82, name: "Relay Agent Information", format: OptionFormat::RelayAgent },
    OptionSpec { code: 100, name: "PCode", format: OptionFormat::Str },
    OptionSpec { code: 101, name: "TCode", format: OptionFormat::Str },
    OptionSpec { code: 108, name: "IPv6-Only Preferred", format: OptionFormat::U32 },
    OptionSpec { code: 114, name: "DHCP Captive-Portal", format: OptionFormat::Str },
    OptionSpec { code: 116, name: "Auto Config", format: OptionFormat::Boolean },
    OptionSpec { code: 118, name: "Subnet Selection", format: OptionFormat::Ip },
    OptionSpec { code: 121, name: "Classless Static Route Option", format: OptionFormat::ClasslessStaticRoute },
    OptionSpec { code: 249, name: "Microsoft Classless Static Route", format: OptionFormat::ClasslessStaticRoute },
    OptionSpec { code: 252, name: "Web Proxy Auto-Discovery", format: OptionFormat::Str },
    OptionSpec { code: 255, name: "End Option", format: OptionFormat::Special },
];

#[derive(Clone, Debug)]
struct Config {
    bind_addr: Ipv4Addr,
    target: Ipv4Addr,
    bind_port: u16,
    target_port: u16,
    giaddr: Ipv4Addr,
    iface: Option<String>,
    raw: bool,
    default_mac: Vec<u8>,
    request_secs: u16,
    quiet: bool,
    query: bool,
    wait: bool,
    requested_options: Vec<String>,
    print_only: Option<String>,
    timeout_seconds: f64,
    tries: u32,
    sent_options: Vec<String>,
    help: bool,
}

enum Sender {
    Udp { socket: UdpSocket, addr: SocketAddrV4 },
    Raw { sender: RawSender, target: Ipv4Addr },
}

enum ReceiveDecision {
    Continue,
    Stop,
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match run(&args) {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("Fatal error: {err}");
            std::process::exit(1);
        }
    }
}

fn run(args: &[String]) -> Result<i32, String> {
    let config = parse_args(args)?;

    if config.wait && !config.query {
        return Err("Option --wait only supported with --query".to_string());
    }

    if !config.quiet {
        eprintln!("dhcptest v{} - Rust rewrite", env!("CARGO_PKG_VERSION"));
        eprintln!("https://github.com/CyberShadow/dhcptest");
        eprintln!("Run with --help for a list of command-line options.");
        eprintln!();
    }

    if config.help {
        print_help(args.first().map(String::as_str).unwrap_or("dhcptest"));
        return Ok(0);
    }

    if config.query {
        run_query(&config).map(|_| 0).or_else(|err| {
            if err == "__exit_1__" {
                Ok(1)
            } else {
                Err(err)
            }
        })
    } else {
        run_prompt(&config)?;
        Ok(0)
    }
}

fn parse_args(args: &[String]) -> Result<Config, String> {
    let mut config = Config {
        bind_addr: Ipv4Addr::UNSPECIFIED,
        target: TARGET_BROADCAST,
        bind_port: CLIENT_PORT,
        target_port: SERVER_PORT,
        giaddr: Ipv4Addr::UNSPECIFIED,
        iface: None,
        raw: false,
        default_mac: generate_default_mac(),
        request_secs: 0,
        quiet: false,
        query: false,
        wait: false,
        requested_options: Vec::new(),
        print_only: None,
        timeout_seconds: 60.0,
        tries: 1,
        sent_options: Vec::new(),
        help: false,
    };

    let mut i = 1usize;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-h" | "--help" => config.help = true,
            "-q" | "--quiet" => config.quiet = true,
            "--query" => config.query = true,
            "--wait" => config.wait = true,
            "-r" | "--raw" => config.raw = true,
            "--bind" => {
                i += 1;
                config.bind_addr = parse_ipv4(require_arg(args, i, "--bind")?)?;
            }
            "--target" => {
                i += 1;
                config.target = parse_ipv4(require_arg(args, i, "--target")?)?;
            }
            "--bind-port" => {
                i += 1;
                config.bind_port = parse_u16(require_arg(args, i, "--bind-port")?, "--bind-port")?;
            }
            "--target-port" => {
                i += 1;
                config.target_port = parse_u16(require_arg(args, i, "--target-port")?, "--target-port")?;
            }
            "--giaddr" => {
                i += 1;
                config.giaddr = parse_ipv4(require_arg(args, i, "--giaddr")?)?;
            }
            "--iface" => {
                i += 1;
                config.iface = Some(require_arg(args, i, "--iface")?.to_string());
            }
            "--mac" => {
                i += 1;
                config.default_mac = parse_mac(require_arg(args, i, "--mac")?)?;
            }
            "--secs" => {
                i += 1;
                config.request_secs = parse_u16(require_arg(args, i, "--secs")?, "--secs")?;
            }
            "--timeout" => {
                i += 1;
                config.timeout_seconds = require_arg(args, i, "--timeout")?
                    .parse::<f64>()
                    .map_err(|_| "Invalid value for --timeout".to_string())?;
                if config.timeout_seconds < 0.0 {
                    return Err("Option --timeout must be >= 0".to_string());
                }
            }
            "--tries" => {
                i += 1;
                config.tries = require_arg(args, i, "--tries")?
                    .parse::<u32>()
                    .map_err(|_| "Invalid value for --tries".to_string())?;
            }
            "--request" => {
                i += 1;
                config.requested_options.push(require_arg(args, i, "--request")?.to_string());
            }
            "--print-only" => {
                i += 1;
                config.print_only = Some(require_arg(args, i, "--print-only")?.to_string());
            }
            "--option" => {
                i += 1;
                config.sent_options.push(require_arg(args, i, "--option")?.to_string());
            }
            _ => return Err(format!("Unknown argument: {arg}")),
        }
        i += 1;
    }

    #[cfg(not(target_os = "linux"))]
    if config.iface.is_some() {
        return Err("--iface is not available on this platform".to_string());
    }

    Ok(config)
}

fn require_arg<'a>(args: &'a [String], index: usize, flag: &str) -> Result<&'a str, String> {
    args.get(index)
        .map(String::as_str)
        .ok_or_else(|| format!("Missing value for {flag}"))
}

fn parse_u16(input: &str, flag: &str) -> Result<u16, String> {
    input.parse::<u16>().map_err(|_| format!("Invalid value for {flag}"))
}

fn parse_ipv4(input: &str) -> Result<Ipv4Addr, String> {
    input
        .parse::<Ipv4Addr>()
        .map_err(|_| format!("Invalid IPv4 address: {input}"))
}

fn generate_default_mac() -> Vec<u8> {
    let mut mac = Vec::with_capacity(6);
    for index in 0..6 {
        let mut byte = rand::random::<u8>();
        if index == 0 {
            byte = (byte & 0xFC) | 0x02;
        }
        mac.push(byte);
    }
    mac
}

fn parse_mac(input: &str) -> Result<Vec<u8>, String> {
    let parts: Vec<&str> = input.split(':').filter(|part| !part.is_empty()).collect();
    if parts.is_empty() || parts.len() > 16 {
        return Err(format!("Invalid MAC address: {input}"));
    }
    parts
        .into_iter()
        .map(|part| u8::from_str_radix(part, 16).map_err(|_| format!("Invalid MAC address: {input}")))
        .collect()
}

fn merge_partial_mac(input: &str, fallback: &[u8]) -> Result<Vec<u8>, String> {
    let prefix = parse_mac(input)?;
    if prefix.len() >= 6 {
        return Ok(prefix);
    }
    let mut mac = prefix;
    for byte in fallback.iter().copied().skip(mac.len()) {
        mac.push(byte);
    }
    Ok(mac)
}

fn print_help(program: &str) {
    eprintln!("Usage: {program} [OPTION]...");
    eprintln!();
    eprintln!("Options:");
    eprintln!("  --bind IP       Listen on the interface with the specified IP.");
    eprintln!("                  The default is to listen on all interfaces (0.0.0.0).");
    eprintln!("                  On Linux, you should use --iface instead.");
    eprintln!("  --target IP     Instead of sending a broadcast packet, send a normal packet");
    eprintln!("                  to this IP.");
    eprintln!("  --bind-port N   Listen on and send packets from this port number instead of");
    eprintln!("                  the standard {}.", CLIENT_PORT);
    eprintln!("  --target-port N Send packets to this port instead of the standard {}.", SERVER_PORT);
    eprintln!("  --giaddr IP     Set giaddr to the specified relay agent IP address.");
    eprintln!("  --iface NAME    Bind to the specified network interface name. Linux only.");
    eprintln!("  --raw           Use raw sockets. Allows spoofing the MAC address in the");
    eprintln!("                  Ethernet header. Linux only. Use with --iface.");
    eprintln!("  --mac MAC       Specify a MAC address for chaddr, in the format");
    eprintln!("                  NN:NN:NN:NN:NN:NN");
    eprintln!("  --secs N        Specify the DHCP secs request field.");
    eprintln!("  --quiet         Suppress program output except received data and errors.");
    eprintln!("  --query         Send a discover packet, wait for replies, print and exit.");
    eprintln!("  --wait          Wait until timeout elapses in --query mode and print all");
    eprintln!("                  matching replies.");
    eprintln!("  --option ARG    Add an option using CODE=VALUE or CODE[FORMAT]=VALUE.");
    eprintln!("  --request N     Request a specific option via DHCP option 55.");
    eprintln!("  --print-only N  Print only the specified option.");
    eprintln!("                  You can override output format with N[FORMAT].");
    eprintln!("  --timeout N     Wait N seconds for a reply before retrying/exiting.");
    eprintln!("                  Default is 60. A value of 0 waits indefinitely.");
    eprintln!("  --tries N       Send N discover packets. Specify 0 to retry indefinitely.");
    eprintln!("  -q, --quiet     Suppress program banner and packet preambles.");
    eprintln!("  -h, --help      Print this help.");
}

fn run_query(config: &Config) -> Result<(), String> {
    let receive_socket = bind_receive_socket(config)?;
    let sender = build_sender(&receive_socket, config)?;
    let sent_packet = generate_packet(config, &config.default_mac)?;
    let timeout = timeout_duration(config.timeout_seconds)?;
    let max_tries = if config.tries == 0 { u32::MAX } else { config.tries };
    let mut got_any_reply = false;

    for attempt in 0..max_tries {
        if !config.quiet && attempt > 0 {
            eprintln!("Retrying, try {}...", attempt + 1);
        }

        sender.send(config, &config.default_mac, &sent_packet)?;
        let sent_xid = sent_packet.xid();
        let matched = receive_packets(&receive_socket, timeout, config.quiet, |packet, address| {
            if packet.xid() != sent_xid {
                return ReceiveDecision::Continue;
            }
            got_any_reply = true;
            if !config.quiet {
                eprintln!("Received packet from {address}:");
            }
            if let Err(err) = print_packet(&mut io::stdout().lock(), &packet, config) {
                eprintln!("Error while printing packet: {err}");
            }
            if config.wait {
                ReceiveDecision::Continue
            } else {
                ReceiveDecision::Stop
            }
        })?;

        if matched && !config.wait {
            return Ok(());
        }
        if got_any_reply {
            return Ok(());
        }
    }

    if !config.quiet {
        let tries_label = if config.tries == 1 { "try" } else { "tries" };
        eprintln!("Giving up after {} {tries_label}.", config.tries);
    }
    Err("__exit_1__".to_string())
}

fn run_prompt(config: &Config) -> Result<(), String> {
    let receive_socket = bind_receive_socket(config)?;
    let sender = build_sender(&receive_socket, config)?;
    let listen_socket = receive_socket
        .try_clone()
        .map_err(|err| format!("Failed to clone socket: {err}"))?;
    let listener_config = config.clone();

    std::thread::spawn(move || {
        let mut buffer = [0u8; 65536];
        loop {
            match listen_socket.recv_from(&mut buffer) {
                Ok((received, address)) => {
                    let data = &buffer[..received];
                    match Message::decode(&mut Decoder::new(data)) {
                        Ok(packet) => {
                            if !listener_config.quiet {
                                eprintln!("Received packet from {address}:");
                            }
                            if let Err(err) = print_packet(&mut io::stdout().lock(), &packet, &listener_config) {
                                eprintln!("Error while printing packet: {err}");
                            }
                        }
                        Err(err) => {
                            eprintln!("Error while parsing packet [{:02X?}]: {err}", data);
                        }
                    }
                }
                Err(err) => {
                    eprintln!("Error on listening thread: {err}");
                    break;
                }
            }
        }
    });

    if !config.quiet {
        eprintln!("Listening for DHCP replies on port {}.", config.bind_port);
        eprintln!("Type \"d\" to broadcast a DHCP discover packet, or \"help\" for details.");
    }

    let stdin = io::stdin();
    let mut handle = stdin.lock();
    let mut line = String::new();
    loop {
        line.clear();
        let count = handle.read_line(&mut line).map_err(|err| err.to_string())?;
        if count == 0 {
            break;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            eprintln!("Enter a command.");
            continue;
        }

        match parts[0].to_ascii_lowercase().as_str() {
            "d" | "discover" => {
                let mac = if let Some(input) = parts.get(1) {
                    merge_partial_mac(input, &config.default_mac)?
                } else {
                    config.default_mac.clone()
                };
                let packet = generate_packet(config, &mac)?;
                sender.send(config, &mac, &packet)?;
            }
            "q" | "quit" | "exit" => break,
            "help" | "?" => {
                eprintln!("Commands:");
                eprintln!("  d / discover [MAC]");
                eprintln!("        Broadcast a DHCP discover packet.");
                eprintln!("  help");
                eprintln!("        Print this message.");
                eprintln!("  q / quit");
                eprintln!("        Quit the program.");
            }
            _ => eprintln!("Unrecognized command."),
        }
    }

    Ok(())
}

fn bind_receive_socket(config: &Config) -> Result<UdpSocket, String> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|err| format!("Failed to create socket: {err}"))?;
    socket
        .set_reuse_address(true)
        .map_err(|err| format!("Failed to set SO_REUSEADDR: {err}"))?;
    if config.target == TARGET_BROADCAST {
        socket
            .set_broadcast(true)
            .map_err(|err| format!("Failed to enable broadcast: {err}"))?;
    }
    #[cfg(target_os = "linux")]
    if let Some(iface) = &config.iface {
        socket
            .bind_device(Some(iface.as_bytes()))
            .map_err(|err| format!("Failed to bind socket to interface {iface}: {err}"))?;
    }
    let bind_addr = SocketAddrV4::new(config.bind_addr, config.bind_port);
    socket
        .bind(&SockAddr::from(bind_addr))
        .map_err(|err| format!("Failed to bind socket to {bind_addr}: {err}"))?;
    Ok(socket.into())
}

fn build_sender(receive_socket: &UdpSocket, config: &Config) -> Result<Sender, String> {
    if config.raw {
        let iface = config
            .iface
            .as_deref()
            .ok_or_else(|| "Interface not specified, please specify an interface with --iface".to_string())?;
        let sender = RawSender::new(iface, config.bind_port, config.target_port)?;
        Ok(Sender::Raw {
            sender,
            target: config.target,
        })
    } else {
        let socket = receive_socket
            .try_clone()
            .map_err(|err| format!("Failed to clone UDP socket: {err}"))?;
        Ok(Sender::Udp {
            socket,
            addr: SocketAddrV4::new(config.target, config.target_port),
        })
    }
}

impl Sender {
    fn send(&self, config: &Config, mac: &[u8], packet: &Message) -> Result<(), String> {
        if !config.quiet {
            let mut stderr = io::stderr().lock();
            writeln!(stderr, "Sending packet:").map_err(|err| err.to_string())?;
            let mut print_config = config.clone();
            print_config.print_only = None;
            print_packet(&mut stderr, packet, &print_config)?;
        }

        let data = encode_message(packet)?;
        match self {
            Sender::Udp { socket, addr } => {
                let sent = socket
                    .send_to(&data, addr)
                    .map_err(|err| format!("sendto error: {err}"))?;
                if sent != data.len() {
                    return Err(format!("Sent only {sent}/{} bytes", data.len()));
                }
            }
            Sender::Raw { sender, target } => sender.send_packet(*target, mac, &data)?,
        }
        Ok(())
    }
}

fn timeout_duration(seconds: f64) -> Result<Option<Duration>, String> {
    if seconds == 0.0 {
        return Ok(None);
    }
    if !seconds.is_finite() || seconds < 0.0 {
        return Err("Invalid timeout".to_string());
    }
    Ok(Some(Duration::from_secs_f64(seconds)))
}

fn receive_packets<F>(
    socket: &UdpSocket,
    timeout: Option<Duration>,
    quiet: bool,
    mut handler: F,
) -> Result<bool, String>
where
    F: FnMut(Message, SocketAddr) -> ReceiveDecision,
{
    let mut buffer = [0u8; 65536];
    let deadline = timeout.and_then(|duration| Instant::now().checked_add(duration));

    loop {
        let remaining = match deadline {
            Some(deadline) => {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                Some(deadline.duration_since(now))
            }
            None => None,
        };

        socket
            .set_read_timeout(remaining)
            .map_err(|err| format!("Failed to set socket timeout: {err}"))?;

        match socket.recv_from(&mut buffer) {
            Ok((received, address)) => {
                let received_data = &buffer[..received];
                match Message::decode(&mut Decoder::new(received_data)) {
                    Ok(packet) => {
                        if matches!(handler(packet, address), ReceiveDecision::Stop) {
                            return Ok(true);
                        }
                    }
                    Err(err) => {
                        eprintln!("Error while parsing packet [{:02X?}]: {err}", received_data);
                    }
                }
            }
            Err(err) if matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => break,
            Err(err) => return Err(format!("socket.receiveFrom returned error: {err}")),
        }
    }

    if !quiet {
        let timeout_text = timeout
            .map(format_duration)
            .unwrap_or_else(|| "infinite wait".to_string());
        eprintln!("Timed out after {timeout_text}.");
    }
    Ok(false)
}

fn format_duration(duration: Duration) -> String {
    if duration.subsec_millis() == 0 {
        format!("{}s", duration.as_secs())
    } else {
        format!("{:.3}s", duration.as_secs_f64())
    }
}

fn generate_packet(config: &Config, mac: &[u8]) -> Result<Message, String> {
    let mut packet = Message::default();
    packet
        .set_chaddr(mac)
        .set_secs(config.request_secs)
        .set_giaddr(config.giaddr)
        .set_flags(Flags::default().set_broadcast());

    if !config.requested_options.is_empty() {
        let requested = config
            .requested_options
            .iter()
            .map(|item| parse_option_code(item))
            .collect::<Result<Vec<_>, _>>()?;
        packet
            .opts_mut()
            .insert(DhcpOption::ParameterRequestList(requested));
    }

    for option in &config.sent_options {
        let parsed = parse_sent_option(option)?;
        packet.opts_mut().insert(parsed);
    }

    if !packet.opts().contains(OptionCode::MessageType) {
        packet
            .opts_mut()
            .insert(DhcpOption::MessageType(MessageType::Discover));
    }

    Ok(packet)
}

fn encode_message(packet: &Message) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    packet
        .encode(&mut Encoder::new(&mut bytes))
        .map_err(|err| format!("Failed to encode packet: {err}"))?;
    Ok(bytes)
}

fn parse_sent_option(input: &str) -> Result<DhcpOption, String> {
    let (lhs, rhs) = input
        .split_once('=')
        .ok_or_else(|| format!("Expected CODE=VALUE syntax in --option: {input}"))?;
    let (code, explicit_format) = parse_option_selector(lhs)?;
    let format = explicit_format.unwrap_or_else(|| option_default_format(code));
    let bytes = parse_option_value(code, format, rhs)?;
    dhcp_option_from_payload(code, bytes)
}

fn parse_option_selector(input: &str) -> Result<(OptionCode, Option<OptionFormat>), String> {
    if let Some(open_bracket) = input.find('[') {
        if !input.ends_with(']') {
            return Err(format!("Malformed option selector: {input}"));
        }
        let code_part = &input[..open_bracket];
        let format_part = &input[open_bracket + 1..input.len() - 1];
        let code = parse_option_code(code_part)?;
        let format = parse_option_format(format_part)?;
        Ok((code, Some(format)))
    } else {
        Ok((parse_option_code(input)?, None))
    }
}

fn parse_option_code(input: &str) -> Result<OptionCode, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Option code cannot be empty".to_string());
    }
    if let Ok(code) = trimmed.parse::<u8>() {
        return Ok(OptionCode::from(code));
    }
    OPTION_SPECS
        .iter()
        .find(|spec| spec.name.eq_ignore_ascii_case(trimmed))
        .map(|spec| OptionCode::from(spec.code))
        .ok_or_else(|| format!("Unknown DHCP option type: {trimmed}"))
}

fn option_spec(code: OptionCode) -> Option<&'static OptionSpec> {
    let code = u8::from(code);
    OPTION_SPECS.iter().find(|spec| spec.code == code)
}

fn option_default_format(code: OptionCode) -> OptionFormat {
    option_spec(code)
        .map(|spec| spec.format)
        .unwrap_or(OptionFormat::Unknown)
}

fn option_name(code: OptionCode) -> String {
    option_spec(code)
        .map(|spec| spec.name.to_string())
        .unwrap_or_else(|| format!("Unknown {}", u8::from(code)))
}

fn parse_option_format(input: &str) -> Result<OptionFormat, String> {
    let lower = input.trim().to_ascii_lowercase();
    match lower.as_str() {
        "special" => Ok(OptionFormat::Special),
        "str" => Ok(OptionFormat::Str),
        "ip" => Ok(OptionFormat::Ip),
        "hex" => Ok(OptionFormat::Hex),
        "boolean" => Ok(OptionFormat::Boolean),
        "u8" => Ok(OptionFormat::U8),
        "u16" => Ok(OptionFormat::U16),
        "u32" | "i32" => Ok(OptionFormat::U32),
        "time" => Ok(OptionFormat::Time),
        "dhcpmessagetype" => Ok(OptionFormat::DhcpMessageType),
        "dhcpoptiontype" => Ok(OptionFormat::DhcpOptionType),
        "netbiosnodetype" => Ok(OptionFormat::NetbiosNodeType),
        "relayagent" => Ok(OptionFormat::RelayAgent),
        "vendorspecificinformation" => Ok(OptionFormat::VendorSpecificInformation),
        "classlessstaticroute" => Ok(OptionFormat::ClasslessStaticRoute),
        "clientidentifier" => Ok(OptionFormat::ClientIdentifier),
        "zerolength" => Ok(OptionFormat::ZeroLength),
        _ => Err(format!("Unknown option format: {input}")),
    }
}

fn parse_option_value(code: OptionCode, format: OptionFormat, value: &str) -> Result<Vec<u8>, String> {
    match format {
        OptionFormat::Special => Err(format!(
            "Can't specify a value for special option {}.",
            u8::from(code)
        )),
        OptionFormat::Unknown => Err(format!(
            "Don't know how to interpret option {}, please specify a format explicitly.",
            u8::from(code)
        )),
        OptionFormat::Str => Ok(value.as_bytes().to_vec()),
        OptionFormat::Ip => parse_ip_bytes(value),
        OptionFormat::Hex => parse_hex_bytes(value),
        OptionFormat::Boolean => parse_list(value, ',')
            .into_iter()
            .map(|item| parse_bool(item).map(u8::from))
            .collect(),
        OptionFormat::U8 => parse_list(value, ',')
            .into_iter()
            .map(|item| item.parse::<u8>().map_err(|_| format!("Invalid u8 value: {item}")))
            .collect(),
        OptionFormat::U16 => {
            let mut bytes = Vec::new();
            for item in parse_list(value, ',') {
                let number = item
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid u16 value: {item}"))?;
                bytes.extend_from_slice(&number.to_be_bytes());
            }
            Ok(bytes)
        }
        OptionFormat::U32 | OptionFormat::Time => {
            let mut bytes = Vec::new();
            for item in parse_list(value, ',') {
                let number = item
                    .parse::<u32>()
                    .map_err(|_| format!("Invalid u32 value: {item}"))?;
                bytes.extend_from_slice(&number.to_be_bytes());
            }
            Ok(bytes)
        }
        OptionFormat::DhcpMessageType => parse_list(value, ',')
            .into_iter()
            .map(parse_message_type)
            .collect(),
        OptionFormat::DhcpOptionType => parse_list(value, ',')
            .into_iter()
            .map(|item| parse_option_code(item).map(u8::from))
            .collect(),
        OptionFormat::NetbiosNodeType => parse_list(value, ',')
            .into_iter()
            .map(parse_netbios_node_type)
            .collect(),
        OptionFormat::RelayAgent => parse_vl_list(value, relay_suboption_code),
        OptionFormat::VendorSpecificInformation => parse_vl_list(value, vendor_suboption_code),
        OptionFormat::ClasslessStaticRoute => Err(
            "Parsing classlessStaticRoute is not implemented yet; please use [hex].".to_string(),
        ),
        OptionFormat::ClientIdentifier => Err(
            "Parsing clientIdentifier is not implemented yet; please use [hex].".to_string(),
        ),
        OptionFormat::ZeroLength => {
            if value.trim() == "present" {
                Ok(Vec::new())
            } else {
                Err("Value for empty options must be \"present\"".to_string())
            }
        }
    }
}

fn parse_bool(input: &str) -> Result<bool, String> {
    match input.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(format!("Invalid boolean value: {input}")),
    }
}

fn parse_ip_bytes(value: &str) -> Result<Vec<u8>, String> {
    let normalized = value.replace(' ', ".").replace(',', ".");
    let bytes: Result<Vec<u8>, String> = normalized
        .split('.')
        .filter(|part| !part.is_empty())
        .map(|part| part.parse::<u8>().map_err(|_| format!("Invalid IP byte: {part}")))
        .collect();
    let bytes = bytes?;
    if bytes.len() % 4 != 0 {
        return Err(format!("Malformed IP address: {value}"));
    }
    Ok(bytes)
}

fn parse_hex_bytes(value: &str) -> Result<Vec<u8>, String> {
    let normalized: String = value
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace() && *ch != ':')
        .collect();
    if normalized.len() % 2 != 0 {
        return Err(format!("Invalid hex string: {value}"));
    }
    normalized
        .as_bytes()
        .chunks(2)
        .map(|chunk| {
            let s = std::str::from_utf8(chunk).map_err(|_| format!("Invalid hex string: {value}"))?;
            u8::from_str_radix(s, 16).map_err(|_| format!("Invalid hex string: {value}"))
        })
        .collect()
}

fn parse_list(value: &str, delimiter: char) -> Vec<&str> {
    value
        .split(delimiter)
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .collect()
}

fn parse_message_type(value: &str) -> Result<u8, String> {
    if let Ok(n) = value.parse::<u8>() {
        return Ok(n);
    }
    let lower = value.trim().to_ascii_lowercase();
    let msg_type = match lower.as_str() {
        "discover" => MessageType::Discover,
        "offer" => MessageType::Offer,
        "request" => MessageType::Request,
        "decline" => MessageType::Decline,
        "ack" => MessageType::Ack,
        "nak" => MessageType::Nak,
        "release" => MessageType::Release,
        "inform" => MessageType::Inform,
        "forcerenew" => MessageType::ForceRenew,
        "leasequery" => MessageType::LeaseQuery,
        "leaseunassigned" => MessageType::LeaseUnassigned,
        "leaseunknown" => MessageType::LeaseUnknown,
        "leaseactive" => MessageType::LeaseActive,
        "bulkleasequery" => MessageType::BulkLeaseQuery,
        "leasequerydone" => MessageType::LeaseQueryDone,
        "activeleasequery" => MessageType::ActiveLeaseQuery,
        "leasequerystatus" => MessageType::LeaseQueryStatus,
        "tls" => MessageType::Tls,
        _ => return Err(format!("Unknown DHCP message type: {value}")),
    };
    Ok(u8::from(msg_type))
}

fn parse_netbios_node_type(value: &str) -> Result<u8, String> {
    let mut bits = 0u8;
    for ch in value.trim().chars() {
        bits |= match ch.to_ascii_uppercase() {
            'B' => 1,
            'P' => 2,
            'M' => 4,
            'H' => 8,
            _ => return Err(format!("Invalid NetBIOS node type: {value}")),
        };
    }
    Ok(bits)
}

fn relay_suboption_code(name: &str) -> Result<Option<u8>, String> {
    if name.eq_ignore_ascii_case("raw") {
        Ok(None)
    } else if name.eq_ignore_ascii_case("agentCircuitID") {
        Ok(Some(1))
    } else if name.eq_ignore_ascii_case("agentRemoteID") {
        Ok(Some(2))
    } else {
        name.parse::<u8>()
            .map(Some)
            .map_err(|_| format!("Unknown relay sub-option: {name}"))
    }
}

fn vendor_suboption_code(name: &str) -> Result<Option<u8>, String> {
    if name.eq_ignore_ascii_case("raw") {
        Ok(None)
    } else {
        name.parse::<u8>()
            .map(Some)
            .map_err(|_| format!("Unknown vendor sub-option: {name}"))
    }
}

fn parse_vl_list<F>(input: &str, parse_code: F) -> Result<Vec<u8>, String>
where
    F: Fn(&str) -> Result<Option<u8>, String>,
{
    let mut result = Vec::new();
    for item in split_csv_quoted(input) {
        let (name, value) = item
            .split_once('=')
            .ok_or_else(|| format!("Expected = in sub-option: {item}"))?;
        let code = parse_code(name.trim())?;
        let bytes = parse_suboption_value(value.trim())?;
        if let Some(code) = code {
            if bytes.len() > 255 {
                return Err("Sub-option value too long".to_string());
            }
            result.push(code);
            result.push(bytes.len() as u8);
        }
        result.extend_from_slice(&bytes);
    }
    Ok(result)
}

fn split_csv_quoted(input: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escape = false;

    for ch in input.chars() {
        if escape {
            current.push(ch);
            escape = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => {
                current.push(ch);
                escape = true;
            }
            '"' => {
                current.push(ch);
                in_quotes = !in_quotes;
            }
            ',' if !in_quotes => {
                let trimmed = current.trim();
                if !trimmed.is_empty() {
                    items.push(trimmed.to_string());
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }

    let trimmed = current.trim();
    if !trimmed.is_empty() {
        items.push(trimmed.to_string());
    }
    items
}

fn parse_suboption_value(value: &str) -> Result<Vec<u8>, String> {
    if let Some(inner) = value.strip_prefix('"').and_then(|rest| rest.strip_suffix('"')) {
        parse_escaped_bytes(inner)
    } else {
        Ok(value.as_bytes().to_vec())
    }
}

fn parse_escaped_bytes(input: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut index = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        if ch != '\\' {
            let mut buf = [0u8; 4];
            let encoded = ch.encode_utf8(&mut buf);
            bytes.extend_from_slice(encoded.as_bytes());
            index += 1;
            continue;
        }

        index += 1;
        let escaped = *chars.get(index).ok_or_else(|| "Trailing backslash in string".to_string())?;
        match escaped {
            '\\' => bytes.push(b'\\'),
            '"' => bytes.push(b'"'),
            '0' => bytes.push(0),
            'n' => bytes.push(b'\n'),
            'r' => bytes.push(b'\r'),
            't' => bytes.push(b'\t'),
            'x' => {
                let hi = *chars.get(index + 1).ok_or_else(|| "Invalid \\x escape".to_string())?;
                let lo = *chars.get(index + 2).ok_or_else(|| "Invalid \\x escape".to_string())?;
                let hex = format!("{hi}{lo}");
                let value = u8::from_str_radix(&hex, 16)
                    .map_err(|_| format!("Invalid hex escape: \\x{hex}"))?;
                bytes.push(value);
                index += 2;
            }
            other => {
                let mut buf = [0u8; 4];
                let encoded = other.encode_utf8(&mut buf);
                bytes.extend_from_slice(encoded.as_bytes());
            }
        }
        index += 1;
    }
    Ok(bytes)
}

fn dhcp_option_from_payload(code: OptionCode, payload: Vec<u8>) -> Result<DhcpOption, String> {
    if payload.len() > u8::MAX as usize {
        return Err(format!(
            "Option {} value is too long ({} bytes)",
            u8::from(code),
            payload.len()
        ));
    }
    let mut encoded = Vec::with_capacity(payload.len() + 2);
    encoded.push(u8::from(code));
    encoded.push(payload.len() as u8);
    encoded.extend_from_slice(&payload);
    match DhcpOption::decode(&mut Decoder::new(&encoded)) {
        Ok(option) => Ok(option),
        Err(_) => Ok(DhcpOption::Unknown(UnknownOption::new(code, payload))),
    }
}

fn option_payload(option: &DhcpOption) -> Result<Vec<u8>, String> {
    let mut encoded = Vec::new();
    option
        .encode(&mut Encoder::new(&mut encoded))
        .map_err(|err| format!("Failed to encode option payload: {err}"))?;

    let mut payload = Vec::new();
    let mut index = 0usize;
    while index < encoded.len() {
        let code = *encoded
            .get(index)
            .ok_or_else(|| "Malformed encoded option".to_string())?;
        if code == 0 || code == 255 {
            index += 1;
            continue;
        }
        let len = usize::from(
            *encoded
                .get(index + 1)
                .ok_or_else(|| "Malformed encoded option length".to_string())?,
        );
        let start = index + 2;
        let end = start + len;
        let chunk = encoded
            .get(start..end)
            .ok_or_else(|| "Malformed encoded option data".to_string())?;
        payload.extend_from_slice(chunk);
        index = end;
    }
    Ok(payload)
}

fn print_packet(writer: &mut dyn Write, packet: &Message, config: &Config) -> Result<(), String> {
    if let Some(print_only) = &config.print_only {
        let (code, explicit_format) = parse_option_selector(print_only)?;
        if let Some(option) = packet.opts().get(code) {
            let payload = option_payload(option)?;
            let format = explicit_format.unwrap_or_else(|| option_default_format(code));
            print_raw_option(writer, &payload, format)?;
        } else if !config.quiet {
            eprintln!("(No option {} in packet)", format_option_code(code));
        }
        return Ok(());
    }

    let opcode = match packet.opcode() {
        v4::Opcode::BootRequest => "BOOTREQUEST",
        v4::Opcode::BootReply => "BOOTREPLY",
        v4::Opcode::Unknown(_) => "UNKNOWN",
    };
    let flags: u16 = packet.flags().into();
    let chaddr = packet
        .chaddr()
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let sname = packet
        .sname()
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        .unwrap_or_default();
    let fname = packet
        .fname()
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        .unwrap_or_default();

    writeln!(
        writer,
        "  op={opcode} chaddr={chaddr} hops={} xid={:08X} secs={} flags={:04X}",
        packet.hops(),
        packet.xid(),
        packet.secs(),
        flags
    )
    .map_err(|err| err.to_string())?;
    writeln!(
        writer,
        "  ciaddr={} yiaddr={} siaddr={} giaddr={} sname={} file={}",
        packet.ciaddr(),
        packet.yiaddr(),
        packet.siaddr(),
        packet.giaddr(),
        sname,
        fname
    )
    .map_err(|err| err.to_string())?;
    writeln!(writer, "  {} options:", packet.opts().len()).map_err(|err| err.to_string())?;

    for (code, option) in packet.opts() {
        write!(writer, "    {}: ", format_option_code(*code)).map_err(|err| err.to_string())?;
        let payload = option_payload(option)?;
        let format = option_default_format(*code);
        print_decoded_option(writer, &payload, format)?;
    }
    Ok(())
}

fn format_option_code(code: OptionCode) -> String {
    format!("{:>3} ({})", u8::from(code), option_name(code))
}

fn print_decoded_option(writer: &mut dyn Write, bytes: &[u8], format: OptionFormat) -> Result<(), String> {
    match decode_option_text(bytes, format) {
        Ok(text) => {
            writeln!(writer, "{text}").map_err(|err| err.to_string())?;
        }
        Err(err) => {
            writeln!(writer, "Decode error ({err}). Raw bytes: {}", maybe_ascii(bytes))
                .map_err(|io_err| io_err.to_string())?;
        }
    }
    Ok(())
}

fn print_raw_option(writer: &mut dyn Write, bytes: &[u8], format: OptionFormat) -> Result<(), String> {
    match format {
        OptionFormat::Str => {
            writer.write_all(bytes).map_err(|err| err.to_string())?;
            writer.flush().map_err(|err| err.to_string())?;
        }
        OptionFormat::Unknown
        | OptionFormat::Hex
        | OptionFormat::RelayAgent
        | OptionFormat::VendorSpecificInformation
        | OptionFormat::ClientIdentifier
        | OptionFormat::ZeroLength => {
            writeln!(writer, "{}", bytes_to_hex(bytes)).map_err(|err| err.to_string())?;
        }
        OptionFormat::Time => {
            let text = decode_option_text(bytes, OptionFormat::U32)?;
            writeln!(writer, "{text}").map_err(|err| err.to_string())?;
        }
        _ => {
            let text = decode_option_text(bytes, format)?;
            writeln!(writer, "{text}").map_err(|err| err.to_string())?;
        }
    }
    Ok(())
}

fn decode_option_text(bytes: &[u8], format: OptionFormat) -> Result<String, String> {
    match format {
        OptionFormat::Special => Err("Special option".to_string()),
        OptionFormat::Unknown | OptionFormat::Hex => Ok(maybe_ascii(bytes)),
        OptionFormat::Str => Ok(String::from_utf8_lossy(bytes).into_owned()),
        OptionFormat::Ip => {
            if bytes.len() % 4 != 0 {
                return Err("Bad IP bytes length".to_string());
            }
            Ok(bytes
                .chunks(4)
                .map(|chunk| Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]).to_string())
                .collect::<Vec<_>>()
                .join(", "))
        }
        OptionFormat::ClasslessStaticRoute => Ok(classless_static_route(bytes).join(", ")),
        OptionFormat::Boolean => Ok(bytes
            .iter()
            .map(|byte| if *byte == 0 { "false" } else { "true" }.to_string())
            .collect::<Vec<_>>()
            .join(", ")),
        OptionFormat::U8 => Ok(bytes
            .iter()
            .map(|byte| byte.to_string())
            .collect::<Vec<_>>()
            .join(", ")),
        OptionFormat::U16 => {
            if bytes.len() % 2 != 0 {
                return Err("Bad u16 bytes length".to_string());
            }
            Ok(bytes
                .chunks(2)
                .map(|chunk| u16::from_be_bytes([chunk[0], chunk[1]]).to_string())
                .collect::<Vec<_>>()
                .join(", "))
        }
        OptionFormat::U32 => {
            if bytes.len() % 4 != 0 {
                return Err("Bad u32 bytes length".to_string());
            }
            Ok(bytes
                .chunks(4)
                .map(|chunk| u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]).to_string())
                .collect::<Vec<_>>()
                .join(", "))
        }
        OptionFormat::Time => {
            if bytes.len() % 4 != 0 {
                return Err("Bad time bytes length".to_string());
            }
            Ok(bytes
                .chunks(4)
                .map(|chunk| {
                    let seconds = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                    format!("{seconds} ({}s)", seconds)
                })
                .collect::<Vec<_>>()
                .join(", "))
        }
        OptionFormat::DhcpMessageType => {
            if bytes.len() != 1 {
                return Err("Bad dhcpMessageType data length".to_string());
            }
            Ok(format!("{:?}", MessageType::from(bytes[0])))
        }
        OptionFormat::DhcpOptionType => Ok(bytes
            .iter()
            .map(|byte| format_option_code(OptionCode::from(*byte)))
            .collect::<Vec<_>>()
            .join(", ")),
        OptionFormat::NetbiosNodeType => {
            if bytes.len() != 1 {
                return Err("Bad netbiosNodeType data length".to_string());
            }
            let value = bytes[0];
            let chars = [('B', 1u8), ('P', 2), ('M', 4), ('H', 8)]
                .into_iter()
                .filter_map(|(label, bit)| if value & bit != 0 { Some(label) } else { None })
                .collect::<String>();
            Ok(chars)
        }
        OptionFormat::VendorSpecificInformation | OptionFormat::RelayAgent => Ok(format_vl_list(bytes)),
        OptionFormat::ClientIdentifier => {
            if bytes.is_empty() {
                return Err("No type".to_string());
            }
            Ok(format!(
                "type={}, clientIdentifier={}",
                bytes[0],
                maybe_ascii(&bytes[1..])
            ))
        }
        OptionFormat::ZeroLength => {
            if bytes.is_empty() {
                Ok("present".to_string())
            } else {
                Err("Expected zero length".to_string())
            }
        }
    }
}

fn maybe_ascii(bytes: &[u8]) -> String {
    let hex = bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    if bytes
        .iter()
        .all(|byte| (0x20..=0x7E).contains(byte) || *byte == 0)
    {
        let parts = bytes
            .split(|byte| *byte == 0)
            .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
            .collect::<Vec<_>>();
        format!("{} ({hex})", parts.join(", "))
    } else {
        hex
    }
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect::<String>()
}

fn format_vl_list(bytes: &[u8]) -> String {
    let mut items = Vec::new();
    let mut index = 0usize;
    while index + 2 <= bytes.len() {
        let code = bytes[index];
        let len = bytes[index + 1] as usize;
        if index + 2 + len > bytes.len() {
            break;
        }
        let data = &bytes[index + 2..index + 2 + len];
        items.push(format!("{code}=\"{}\"", escape_bytes(data)));
        index += 2 + len;
    }
    if index < bytes.len() {
        items.push(format!("raw=\"{}\"", escape_bytes(&bytes[index..])));
    }
    items.join(", ")
}

fn escape_bytes(bytes: &[u8]) -> String {
    let mut output = String::new();
    for &byte in bytes {
        match byte {
            b'\\' => output.push_str("\\\\"),
            b'"' => output.push_str("\\\""),
            0 => output.push_str("\\0"),
            b'\n' => output.push_str("\\n"),
            b'\r' => output.push_str("\\r"),
            b'\t' => output.push_str("\\t"),
            0x20..=0x7E => output.push(byte as char),
            _ => output.push_str(&format!("\\x{byte:02X}")),
        }
    }
    output
}

fn classless_static_route(bytes: &[u8]) -> Vec<String> {
    let mut result = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        let entry = (|| -> Result<String, String> {
            let mask_bits = *bytes
                .get(index)
                .ok_or_else(|| "Not enough bytes for route mask".to_string())?;
            index += 1;
            if mask_bits > 32 {
                return Err("Too many bits in mask length".to_string());
            }
            let significant = usize::from(mask_bits.div_ceil(8));
            let mut subnet = [0u8; 4];
            let subnet_end = index + significant;
            let subnet_bytes = bytes
                .get(index..subnet_end)
                .ok_or_else(|| "Not enough bytes for route subnet".to_string())?;
            subnet[..significant].copy_from_slice(subnet_bytes);
            index = subnet_end;

            let router_end = index + 4;
            let router_bytes = bytes
                .get(index..router_end)
                .ok_or_else(|| "Not enough bytes for router IP".to_string())?;
            index = router_end;
            let router = Ipv4Addr::new(router_bytes[0], router_bytes[1], router_bytes[2], router_bytes[3]);
            let subnet = Ipv4Addr::new(subnet[0], subnet[1], subnet[2], subnet[3]);
            Ok(format!("{subnet}/{mask_bits} -> {router}"))
        })();

        match entry {
            Ok(route) => result.push(route),
            Err(err) => {
                result.push(format!("(Error: {err}) {}", maybe_ascii(bytes)));
                break;
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_classless_static_route() {
        let routes = classless_static_route(&[0x18, 0xC0, 0xA8, 0x02, 0xC0, 0xA8, 0x01, 0x32]);
        assert_eq!(routes, vec!["192.168.2.0/24 -> 192.168.1.50"]);
    }

    #[test]
    fn parse_selector_with_format() {
        let (code, format) = parse_option_selector("43[hex]").expect("selector should parse");
        assert_eq!(u8::from(code), 43);
        assert_eq!(format, Some(OptionFormat::Hex));
    }

    #[test]
    fn build_message_type_option() {
        let option = parse_sent_option("53=request").expect("option should parse");
        match option {
            DhcpOption::MessageType(MessageType::Request) => {}
            other => panic!("unexpected option: {other:?}"),
        }
    }

    #[test]
    fn parse_relay_agent_value() {
        let bytes = parse_option_value(
            OptionCode::RelayAgentInformation,
            OptionFormat::RelayAgent,
            "agentCircuitID=\"foo\", agentRemoteID=\"bar\"",
        )
        .expect("relay option should parse");
        assert_eq!(
            bytes,
            vec![1, 3, b'f', b'o', b'o', 2, 3, b'b', b'a', b'r']
        );
    }
}
