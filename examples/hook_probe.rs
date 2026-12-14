use std::env;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::Command;
use std::time::Duration;

fn main() {
    let data_addr = env::var("IBIND_TEST_DATA_ADDR").expect("IBIND_TEST_DATA_ADDR");

    if env::var("IBIND_TEST_ROLE").as_deref() == Ok("child") {
        let mut s = TcpStream::connect(&data_addr).expect("child connect data");
        let _ = s.write_all(b"CHILD\n");
        let _ = s.flush();
        std::thread::sleep(Duration::from_millis(350));
        return;
    }

    let ctrl_addr = env::var("IBIND_TEST_CTRL_ADDR").expect("IBIND_TEST_CTRL_ADDR");
    let mut ctrl = TcpStream::connect(&ctrl_addr).expect("connect ctrl loopback");
    let ctrl_reader_stream = ctrl.try_clone().expect("clone ctrl");
    let mut reader = BufReader::new(ctrl_reader_stream);

    let mut s1 = Some(TcpStream::connect(&data_addr).expect("connect s1"));
    if let Some(ref mut stream) = s1 {
        let _ = stream.write_all(b"S1\n");
        let _ = stream.flush();
    }
    let _ = ctrl.write_all(b"READY\n");
    let _ = ctrl.flush();

    let mut s2: Option<TcpStream> = None;
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        match line.trim() {
            "OPEN2" => {
                let mut stream = TcpStream::connect(&data_addr).expect("connect s2");
                let _ = stream.write_all(b"S2\n");
                let _ = stream.flush();
                s2 = Some(stream);
                let _ = ctrl.write_all(b"OPENED2\n");
                let _ = ctrl.flush();
            }
            "CLOSE1" => {
                drop(s1.take());
                let _ = ctrl.write_all(b"CLOSED1\n");
                let _ = ctrl.flush();
            }
            "CHECK_S2_SHUTDOWN" => {
                let mut closed = false;
                if let Some(ref mut stream) = s2 {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 16];
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => closed = true,
                        Ok(_) => closed = false,
                    }
                }
                if closed {
                    drop(s2.take());
                    let _ = ctrl.write_all(b"S2_SHUTDOWN_OK\n");
                } else {
                    let _ = ctrl.write_all(b"S2_STILL_OPEN\n");
                }
                let _ = ctrl.flush();
            }
            "SPAWN_CHILD" => {
                let exe = env::current_exe().expect("current_exe");
                let status = Command::new(exe)
                    .env("IBIND_TEST_ROLE", "child")
                    .status()
                    .expect("spawn child");
                if status.success() {
                    let _ = ctrl.write_all(b"CHILD_DONE\n");
                } else {
                    let _ = ctrl.write_all(b"CHILD_FAIL\n");
                }
                let _ = ctrl.flush();
            }
            "EXIT" => break,
            _ => {}
        }
    }
}
