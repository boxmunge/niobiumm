#![allow(clippy::unwrap_used)]
use nbm_testkit::http::{send, Req};
use std::io::{Read, Write};
use std::net::TcpListener;

#[test]
fn raw_client_sends_headers_verbatim_and_parses_the_reply() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        let mut buf = [0u8; 2048];
        let n = c.read(&mut buf).unwrap();
        c.write_all(b"HTTP/1.1 302 Found\r\nSet-Cookie: a=1\r\nset-cookie: b=2\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n").unwrap();
        buf[..n].to_vec()
    });
    let req = Req::get("/x?y=1")
        .proxied("a.example.com", "tok")
        .header("X-Raw", [0xffu8, b'z']);
    let r = send(port, &req);
    let seen = h.join().unwrap();
    let t = String::from_utf8_lossy(&seen);
    assert!(t.starts_with("GET /x?y=1 HTTP/1.1\r\n"), "{t}");
    for want in [
        "Host: a.example.com\r\n",
        "X-Idp-Proxy: tok\r\n",
        "X-Forwarded-For: 192.0.2.10\r\n",
        "X-Forwarded-Proto: https\r\n",
        "Connection: close\r\n",
    ] {
        assert!(t.contains(want), "{want} missing from {t}");
    }
    assert!(
        seen.windows(5).any(|w| w == b"X-Raw") && seen.windows(3).any(|w| w == [b' ', 0xff, b'z'])
    );
    assert_eq!((r.status, r.text().as_str()), (302, "abcde"));
    assert_eq!(r.all("SET-COOKIE"), ["a=1", "b=2"]);
    assert_eq!(r.header("set-cookie"), Some("a=1"));
}

#[test]
fn early_answer_and_close_during_a_large_write_still_returns_the_reply() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        let mut buf = [0u8; 1024];
        let _ = c.read(&mut buf).unwrap();
        c.write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
    });
    let r = send(port, &Req::new("POST", "/big").body(vec![b'a'; 64 << 20]));
    h.join().unwrap();
    assert_eq!(r.status, 413);
}

#[test]
fn reset_after_partial_reply_returns_what_arrived() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        let mut buf = [0u8; 1024];
        let _ = c.read(&mut buf).unwrap();
        c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\npart")
            .unwrap();
        c.flush().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        // Closing with unread input makes the kernel reset the connection.
        drop(c);
    });
    let r = send(port, &Req::get("/").body("unread tail ".repeat(1000)));
    h.join().unwrap();
    assert_eq!((r.status, r.text().as_str()), (200, "part"));
}

#[test]
fn no_host_sends_no_host_header() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        let mut buf = [0u8; 2048];
        let n = c.read(&mut buf).unwrap();
        c.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).to_lowercase()
    });
    let r = send(port, &Req::get("/").no_host());
    let seen = h.join().unwrap();
    assert_eq!(r.status, 400);
    assert!(!seen.contains("host:"), "{seen}");
}
