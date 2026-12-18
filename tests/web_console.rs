#![cfg(feature = "web")]

use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

struct Server {
    child: Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_server(port: u16) -> Server {
    let bin = env!("CARGO_BIN_EXE_deepdive");
    let child = Command::new(bin)
        .args(["web", "--port", &port.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn server");
    // wait for readiness
    for _ in 0..40 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }
    Server { child }
}

#[test]
fn health_and_scan() {
    let port = 18091;
    let _server = start_server(port);
    let base = format!("http://127.0.0.1:{}", port);

    // health
    let resp = ureq_get(&format!("{}/api/health", base));
    assert!(resp.contains("\"status\":\"ok\""));

    // fixture
    let dir = std::env::temp_dir().join("deepdive-web-test");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut f = std::fs::File::create(dir.join("bad.js")).unwrap();
    writeln!(f, "eval(userInput);").unwrap();

    // scan
    let body = format!(
        r#"{{"target":"{}","offline":true}}"#,
        dir.display().to_string().replace('\\', "\\\\")
    );
    let r = ureq_post(&format!("{}/api/scan", base), &body);
    let job_id = extract_job_id(&r);

    // poll
    for _ in 0..60 {
        let j = ureq_get(&format!("{}/api/jobs/{}", base, job_id));
        if j.contains("\"Completed\"") || j.contains("\"Failed\"") {
            assert!(j.contains("\"Completed\""), "job did not complete: {}", j);
            assert!(
                j.contains("REVIEW")
                    || j.contains("SAFE")
                    || j.contains("UNSAFE")
                    || j.contains("BLOCK")
            );
            return;
        }
        thread::sleep(Duration::from_millis(500));
    }
    panic!("job did not finish in time");
}

// Minimal HTTP helpers without extra deps (ureq not available); use std::net::TcpStream.
fn ureq_get(url: &str) -> String {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    // parse host/port/path
    let url = url.trim_start_matches("http://");
    let (hostport, path) = url.split_once('/').unwrap_or((url, ""));
    let path = format!("/{}", path);
    let mut stream = TcpStream::connect(hostport).unwrap();
    write!(
        stream,
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        path, hostport
    )
    .unwrap();
    let mut buf = String::new();
    stream.read_to_string(&mut buf).unwrap();
    // body after blank line
    buf.split("\r\n\r\n").nth(1).unwrap_or("").to_string()
}

fn ureq_post(url: &str, body: &str) -> String {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    let url = url.trim_start_matches("http://");
    let (hostport, path) = url.split_once('/').unwrap_or((url, ""));
    let path = format!("/{}", path);
    let mut stream = TcpStream::connect(hostport).unwrap();
    write!(
        stream,
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        path, hostport, body.len(), body
    )
    .unwrap();
    let mut buf = String::new();
    stream.read_to_string(&mut buf).unwrap();
    buf.split("\r\n\r\n").nth(1).unwrap_or("").to_string()
}

#[test]
fn auth_required() {
    let port = 18092;
    let _server = start_server_with_token(port, "secret");
    let base = format!("http://127.0.0.1:{}", port);
    let (status, _) = http("GET", &format!("{}/api/health", base), &[], "");
    assert_eq!(status, 401);
    let (status, body) = http(
        "GET",
        &format!("{}/api/health", base),
        &[("Authorization", "Bearer secret")],
        "",
    );
    assert_eq!(status, 200);
    assert!(body.contains("\"status\":\"ok\""));
}

#[test]
fn cancel_job_works() {
    let port = 18093;
    let _server = start_server(port);
    let base = format!("http://127.0.0.1:{}", port);
    let dir = std::env::temp_dir().join("deepdive-web-cancel");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // create many files to keep scan running
    for i in 0..2000 {
        std::fs::write(dir.join(format!("f{}.txt", i)), "hello world").unwrap();
    }
    let body = format!(
        r#"{{"target":"{}","deep":true,"offline":true}}"#,
        dir.display().to_string().replace('\\', "\\\\")
    );
    let (status, resp) = http("POST", &format!("{}/api/scan", base), &[], &body);
    assert_eq!(status, 200);
    let job_id = extract_job_id(&resp);
    // let it start
    std::thread::sleep(std::time::Duration::from_millis(500));
    let (status, _) = http("DELETE", &format!("{}/api/jobs/{}", base, job_id), &[], "");
    assert_eq!(status, 204);
    // poll for cancelled
    for _ in 0..20 {
        let (_, j) = http("GET", &format!("{}/api/jobs/{}", base, job_id), &[], "");
        if j.contains("Cancelled") {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    panic!("job not cancelled");
}

fn start_server_with_token(port: u16, token: &str) -> Server {
    let bin = env!("CARGO_BIN_EXE_deepdive");
    let child = Command::new(bin)
        .args(["web", "--port", &port.to_string(), "--token", token])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn server");
    for _ in 0..40 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    Server { child }
}

fn http(method: &str, url: &str, headers: &[(&str, &str)], body: &str) -> (u16, String) {
    use std::io::{Read, Write};
    let url = url.trim_start_matches("http://");
    let (hostport, path) = url.split_once('/').unwrap_or((url, ""));
    let path = format!("/{}", path);
    let mut stream = std::net::TcpStream::connect(hostport).unwrap();
    write!(
        stream,
        "{} {} HTTP/1.1\r\nHost: {}\r\n",
        method, path, hostport
    )
    .unwrap();
    for (k, v) in headers {
        write!(stream, "{}: {}\r\n", k, v).unwrap();
    }
    if !body.is_empty() {
        write!(
            stream,
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        )
        .unwrap();
    }
    write!(stream, "Connection: close\r\n\r\n").unwrap();
    if !body.is_empty() {
        write!(stream, "{}", body).unwrap();
    }
    let mut buf = String::new();
    stream.read_to_string(&mut buf).unwrap();
    // status code
    let status = buf
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = buf.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

fn extract_job_id(s: &str) -> String {
    // find "job_id":"..."
    let key = "\"job_id\":\"";
    let i = s.find(key).unwrap() + key.len();
    let rest = &s[i..];
    let j = rest.find('"').unwrap();
    rest[..j].to_string()
}
