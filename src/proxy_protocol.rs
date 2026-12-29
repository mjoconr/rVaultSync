//! PROXY protocol v1/v2 reader for the tunnel listener.
//!
//! OpenTunnel terminates TLS and, when a route enables PROXY protocol, writes
//! a header with the visitor's address before the decrypted HTTP bytes. The
//! tunnel listener requires that header so visitor addresses are known and
//! loopback is never treated as a local client.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// 12-byte signature at the start of every PROXY v2 header.
const V2_SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
/// Spec maximum for a v1 line, including CRLF.
const V1_MAX: usize = 107;
/// Cap v2 payloads so a bad sender cannot force a huge allocation.
const V2_MAX_PAYLOAD: usize = 512;

/// A TCP stream that first yields leftover bytes after the PROXY header.
#[derive(Debug)]
pub struct PrefixedStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: TcpStream,
}

impl PrefixedStream {
    fn new(prefix: Vec<u8>, inner: TcpStream) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rest = &self.prefix[self.pos..];
            let n = rest.len().min(buf.remaining());
            buf.put_slice(&rest[..n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Read a PROXY v1 or v2 header from `stream`.
///
/// Returns the visitor address (`None` for UNKNOWN / LOCAL) and a stream that
/// replays any bytes already read past the header.
pub async fn read_proxy_header(
    mut stream: TcpStream,
) -> io::Result<(Option<SocketAddr>, PrefixedStream)> {
    let mut first = [0u8; 12];
    stream.read_exact(&mut first).await?;
    if first.starts_with(b"PROXY ") {
        read_v1(stream, first).await
    } else if first == V2_SIGNATURE {
        read_v2(stream).await
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "tunnel connection missing PROXY protocol header",
        ))
    }
}

async fn read_v1(
    mut stream: TcpStream,
    first: [u8; 12],
) -> io::Result<(Option<SocketAddr>, PrefixedStream)> {
    let mut buf = first.to_vec();
    loop {
        if buf.len() >= 2 && buf.ends_with(b"\r\n") {
            break;
        }
        if buf.len() >= V1_MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PROXY v1 header too long",
            ));
        }
        let mut b = [0u8; 1];
        stream.read_exact(&mut b).await?;
        buf.push(b[0]);
    }
    let line = std::str::from_utf8(&buf[..buf.len() - 2])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "PROXY v1 header is not UTF-8"))?;
    let visitor = parse_v1_line(line)?;
    Ok((visitor, PrefixedStream::new(Vec::new(), stream)))
}

fn parse_v1_line(line: &str) -> io::Result<Option<SocketAddr>> {
    let mut parts = line.split(' ');
    if parts.next() != Some("PROXY") {
        return Err(invalid("PROXY v1 header must start with PROXY"));
    }
    let proto = parts
        .next()
        .ok_or_else(|| invalid("PROXY v1 header is truncated"))?;
    if proto == "UNKNOWN" {
        return Ok(None);
    }
    let src = parts
        .next()
        .ok_or_else(|| invalid("PROXY v1 header missing source address"))?;
    let _dst = parts
        .next()
        .ok_or_else(|| invalid("PROXY v1 header missing destination address"))?;
    let src_port = parts
        .next()
        .ok_or_else(|| invalid("PROXY v1 header missing source port"))?;
    let _dst_port = parts
        .next()
        .ok_or_else(|| invalid("PROXY v1 header missing destination port"))?;
    if parts.next().is_some() {
        return Err(invalid("PROXY v1 header has extra fields"));
    }
    let ip: IpAddr = match proto {
        "TCP4" => IpAddr::V4(
            src.parse::<Ipv4Addr>()
                .map_err(|_| invalid("PROXY v1 TCP4 source is not IPv4"))?,
        ),
        "TCP6" => IpAddr::V6(
            src.parse::<Ipv6Addr>()
                .map_err(|_| invalid("PROXY v1 TCP6 source is not IPv6"))?,
        ),
        _ => return Err(invalid("PROXY v1 protocol must be TCP4, TCP6 or UNKNOWN")),
    };
    let port: u16 = src_port
        .parse()
        .map_err(|_| invalid("PROXY v1 source port is invalid"))?;
    Ok(Some(SocketAddr::new(unmap(ip), port)))
}

async fn read_v2(mut stream: TcpStream) -> io::Result<(Option<SocketAddr>, PrefixedStream)> {
    let mut rest = [0u8; 4];
    stream.read_exact(&mut rest).await?;
    let ver_cmd = rest[0];
    let family = rest[1];
    let len = u16::from_be_bytes([rest[2], rest[3]]) as usize;
    if ver_cmd >> 4 != 2 {
        return Err(invalid("PROXY v2 version is not 2"));
    }
    if len > V2_MAX_PAYLOAD {
        return Err(invalid("PROXY v2 header too long"));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    let visitor = parse_v2(ver_cmd & 0x0f, family, &payload)?;
    Ok((visitor, PrefixedStream::new(Vec::new(), stream)))
}

fn parse_v2(command: u8, family: u8, payload: &[u8]) -> io::Result<Option<SocketAddr>> {
    match command {
        0x00 => Ok(None), // LOCAL
        0x01 => match family {
            0x11 => {
                // TCP over IPv4
                if payload.len() < 12 {
                    return Err(invalid("PROXY v2 TCP4 address block is truncated"));
                }
                let ip = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
                let port = u16::from_be_bytes([payload[8], payload[9]]);
                Ok(Some(SocketAddr::from((ip, port))))
            }
            0x21 => {
                // TCP over IPv6
                if payload.len() < 36 {
                    return Err(invalid("PROXY v2 TCP6 address block is truncated"));
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&payload[..16]);
                let ip = unmap(IpAddr::V6(Ipv6Addr::from(octets)));
                let port = u16::from_be_bytes([payload[32], payload[33]]);
                Ok(Some(SocketAddr::new(ip, port)))
            }
            0x00 => Ok(None),
            _ => Err(invalid("PROXY v2 address family is not TCP4 or TCP6")),
        },
        _ => Err(invalid("PROXY v2 command is not LOCAL or PROXY")),
    }
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        other => other,
    }
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Address used when PROXY reports UNKNOWN/LOCAL: unspecified, never loopback.
pub fn unknown_visitor() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
}

/// Build a PROXY v2 header (TCP4). Used by tests and the tunnel client path.
#[doc(hidden)]
pub fn test_v2_tcp4(src: SocketAddr) -> Vec<u8> {
    let SocketAddr::V4(src) = src else {
        panic!("test helper expects IPv4");
    };
    let mut body = Vec::with_capacity(12);
    body.extend_from_slice(&src.ip().octets());
    body.extend_from_slice(&Ipv4Addr::UNSPECIFIED.octets());
    body.extend_from_slice(&src.port().to_be_bytes());
    body.extend_from_slice(&443u16.to_be_bytes());
    let mut header = Vec::with_capacity(16 + body.len());
    header.extend_from_slice(&V2_SIGNATURE);
    header.push(0x21);
    header.push(0x11);
    header.extend_from_slice(&(body.len() as u16).to_be_bytes());
    header.extend_from_slice(&body);
    header
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    #[tokio::test]
    async fn parses_v1_tcp4_and_unknown() {
        let (mut client, server) = pair().await;
        client
            .write_all(b"PROXY TCP4 203.0.113.9 0.0.0.0 51234 443\r\nGET /")
            .await
            .unwrap();
        let (visitor, mut rest) = read_proxy_header(server).await.unwrap();
        assert_eq!(visitor, Some("203.0.113.9:51234".parse().unwrap()));
        let mut leftover = [0u8; 5];
        rest.read_exact(&mut leftover).await.unwrap();
        assert_eq!(&leftover, b"GET /");

        let (mut client, server) = pair().await;
        client.write_all(b"PROXY UNKNOWN\r\n").await.unwrap();
        let (visitor, _) = read_proxy_header(server).await.unwrap();
        assert_eq!(visitor, None);
    }

    #[tokio::test]
    async fn parses_v2_tcp4() {
        let (mut client, server) = pair().await;
        let src: SocketAddr = "198.51.100.7:4242".parse().unwrap();
        let mut bytes = test_v2_tcp4(src);
        bytes.extend_from_slice(b"GET /health");
        client.write_all(&bytes).await.unwrap();
        let (visitor, mut rest) = read_proxy_header(server).await.unwrap();
        assert_eq!(visitor, Some(src));
        let mut leftover = [0u8; 11];
        rest.read_exact(&mut leftover).await.unwrap();
        assert_eq!(&leftover, b"GET /health");
    }

    #[tokio::test]
    async fn rejects_plain_http_without_proxy_header() {
        let (mut client, server) = pair().await;
        client
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let err = read_proxy_header(server).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn unknown_visitor_is_not_loopback() {
        assert!(!unknown_visitor().ip().is_loopback());
    }
}
