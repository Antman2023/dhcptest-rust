# dhcptest-rust

`dhcptest-rust` is a Rust rewrite of [`dhcptest`](https://github.com/CyberShadow/dhcptest). It sends DHCP packets, listens for replies, and prints decoded packet contents.

The current implementation is centered on DHCP Discover-based probing, with flexible DHCP option encoding and decoding for common testing scenarios.

## Features

- One-shot query mode: send a packet, wait for replies, print results, and exit.
- Interactive mode: keep listening and send Discover packets on demand.
- `--request` support for building Option 55 (Parameter Request List).
- `--option` support for injecting custom DHCP options.
- `--print-only` support for scripting and extracting a single option.
- Linux-only `--iface` and `--raw` support for interface binding and raw packet sending.

## Build

```bash
cargo build
```

Release build:

```bash
cargo build --release
```

Show help:

```bash
cargo run -- --help
```

Run tests:

```bash
cargo test
```

## Quick Start

### One-shot query mode

Send a DHCP Discover broadcast and request a few common options:

```bash
cargo run -- --query --request 1 --request 3 --request 6 --request 15
```

Print only the host name option (Option 12):

```bash
cargo run -- --query --request 12 --print-only "12[str]"
```

Wait for all matching replies until the timeout expires:

```bash
cargo run -- --query --wait --timeout 10
```

Send to a specific target instead of broadcast:

```bash
cargo run -- --query --target 192.168.1.1
```

In query mode, the process exits with code `1` if no matching reply is received before giving up.

### Interactive mode

If `--query` is not used, the program starts in interactive mode and keeps listening for DHCP replies:

```bash
cargo run --
```

Available commands:

- `d` or `discover`: send a DHCP Discover packet.
- `discover 02:11:22`: send with a partial MAC prefix; the remaining bytes are filled from the startup default MAC.
- `help`: print interactive help.
- `q`, `quit`, or `exit`: quit the program.

## Common Options

### Network and transport

- `--bind IP`: bind the receive socket to a specific local IPv4 address. Default: `0.0.0.0`.
- `--target IP`: send to a specific target address instead of `255.255.255.255`.
- `--bind-port N`: local port to bind. Default: `68`.
- `--target-port N`: destination port. Default: `67`.
- `--timeout N`: reply timeout in seconds. Default: `60`. Use `0` to wait forever.
- `--tries N`: number of attempts. Use `0` for infinite retries.
- `--quiet`: suppress the banner and send preamble output.

### DHCP fields

- `--mac MAC`: set `chaddr`, for example `02:11:22:33:44:55`.
- `--secs N`: set the DHCP `secs` field.
- `--giaddr IP`: set the DHCP `giaddr` field.

### DHCP options

- `--request N`: append an item to Option 55. This flag may be repeated.
- `--option ARG`: append a DHCP option using `CODE=VALUE` or `CODE[FORMAT]=VALUE`.
- `--print-only N`: print only one option. `N[FORMAT]` can be used to override the output format.

## `--option` Syntax

`CODE` may be a numeric option code or a built-in option name. `FORMAT` is optional; if omitted, the program uses the default format for that option.

Supported format keywords:

- `str`
- `ip`
- `hex`
- `boolean`
- `u8`
- `u16`
- `u32`
- `time`
- `dhcpMessageType`
- `dhcpOptionType`
- `netbiosNodeType`
- `relayAgent`
- `vendorSpecificInformation`
- `classlessStaticRoute`
- `clientIdentifier`
- `zeroLength`

Examples:

```bash
cargo run -- --query --option "12[str]=test-host"
```

```bash
cargo run -- --query --option "53[dhcpMessageType]=discover"
```

```bash
cargo run -- --query --option "55[dhcpOptionType]=1,3,6,15"
```

```bash
cargo run -- --query --option "80[zeroLength]=present"
```

```bash
cargo run -- --query --option "43[vendorSpecificInformation]=1=\"foo\",2=\"bar\""
```

Notes:

- `classlessStaticRoute` and `clientIdentifier` can be decoded for output, but command-line construction is not implemented yet. Use `[hex]` for those cases.
- `hex` accepts plain hexadecimal and also forms with spaces or colons.
- `ip` encodes data in 4-byte groups, so it works for one or multiple IPv4 addresses.

## Platform Notes

- Regular UDP mode is intended to work on platforms with IPv4 UDP sockets.
- `--iface` is available on Linux only.
- `--raw` is available on Linux only and must be used together with `--iface`.
- On Unix-like systems, binding to port `68` or using raw sockets may require elevated privileges.

## Project Layout

- `src/main.rs`: argument parsing, packet generation, send/receive flow, and DHCP option encode/decode logic.
- `src/platform.rs`: platform-specific raw socket sender implementation.
