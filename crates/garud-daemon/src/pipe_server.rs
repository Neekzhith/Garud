//! Named Pipe server for `\\.\pipe\garud_ipc`.
//!
//! One thread per connected client, bounded by `MAX_CLIENTS`. Every frame is
//! validated by `core-ipc` framing before the daemon acts on it. A bad frame
//! closes the connection with a logged reason.

use std::collections::VecDeque;
use std::fs::File;
use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;

use core_ipc::{read_frame, write_frame, ClientMessage};

use crate::service::Shared;
use crate::winapi::pipe::{accept_client, identify_client};

/// Hard cap on concurrent client connections.
const MAX_CLIENTS: usize = 32;

/// Accepts clients until the process ends. Each client is served on its own
/// thread, bounded by `MAX_CLIENTS`. When at capacity, new connections wait
/// briefly so a single client cannot starve the pipe forever.
pub fn serve(pipe_name: &str, shared: Arc<Shared>) {
    serve_with(pipe_name, shared, accept_client);
}

/// [`serve`] with an injectable instance creator, so tests can supply a DACL
/// that lets a non-elevated process create several instances of one name.
fn serve_with(
    pipe_name: &str,
    shared: Arc<Shared>,
    accept: fn(&str, bool) -> io::Result<File>,
) {
    let mut pending: VecDeque<File> = VecDeque::new();
    let mut clients: Vec<thread::JoinHandle<io::Result<()>>> = Vec::new();

    // The first instance carries FILE_FLAG_FIRST_PIPE_INSTANCE; every later
    // instance is a normal duplex instance accepting further clients.
    let mut first = true;
    loop {
        if shared.shutdown.load(Ordering::Relaxed) {
            break;
        }
        // Reap finished client threads so we stay under the cap.
        clients = clients
            .into_iter()
            .filter_map(|handle| {
                if handle.is_finished() {
                    let _ = handle.join();
                    None
                } else {
                    Some(handle)
                }
            })
            .collect();

        if clients.len() >= MAX_CLIENTS {
            // Wait for a finished client thread to be reaped on the next pass.
            thread::sleep(Duration::from_millis(50));
            continue;
        }

        let file = match accept(pipe_name, first) {
            Ok(file) => file,
            Err(err) => {
                eprintln!("pipe accept failed: {err}");
                thread::sleep(Duration::from_millis(500));
                continue;
            }
        };
        first = false;

        // Serve any pending backlog first, then this client.
        pending.push_back(file);
        while let Some(client_file) = pending.pop_front() {
            if clients.len() >= MAX_CLIENTS {
                pending.push_front(client_file);
                break;
            }
            let server_shared = Arc::clone(&shared);
            clients.push(thread::spawn(move || {
                handle_client(client_file, &server_shared)
            }));
        }
    }
}

/// Serves one client connection to completion.
#[allow(dead_code)]
pub fn serve_once(pipe_name: &str, shared: &Shared) -> io::Result<()> {
    let file = accept_client(pipe_name, true)?;
    let _ = handle_client(file, shared);
    Ok(())
}

fn handle_client(mut file: File, shared: &Shared) -> io::Result<()> {
    let caller = identify_client(&file);
    loop {
        let message: ClientMessage = match read_frame(&mut file) {
            Ok(message) => message,
            Err(err) if err.is_closed() => break,
            Err(err) => {
                eprintln!("closing pipe client: {err}");
                break;
            }
        };

        let response = shared.respond_as(message, &caller);
        if let Err(err) = write_frame(&mut file, &response) {
            eprintln!("closing pipe client: {err}");
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    use core_ipc::{
        ClientMessage, CpuSample, ErrorCode, HistoryResolution, Request, Response, ServerMessage,
        TelemetryFrame, PROTOCOL_VERSION,
    };

    use crate::sampler::Sample;
    use crate::store::Store;
    use crate::winapi::pipe::{accept_client_for_test, connect};

    fn test_pipe_name() -> String {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        format!(
            r"\\.\pipe\garud_ipc_test_{}_{}_{}",
            std::process::id(),
            n,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        )
    }

    fn connect_with_retry(name: &str) -> File {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match connect(name) {
                Ok(file) => return file,
                Err(err) => {
                    if Instant::now() >= deadline {
                        panic!("could not connect to {name}: {err}");
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }

    #[test]
    fn pipe_serves_live_and_history_queries() {
        let db = std::env::temp_dir().join(format!("garud_pipe_test_{}.db", std::process::id()));
        let _ = std::fs::remove_file(&db);
        let store = Store::open(&db).expect("open store");

        let frame = TelemetryFrame {
            timestamp_ms: 1_000_000,
            cpu: CpuSample {
                usage_percent: 42.0,
                package_temp_c: Some(50.0),
                per_core_percent: Vec::new(),
            },
            ..TelemetryFrame::default()
        };
        store.insert_frame(&frame).expect("insert");
        store.fold_ring_to_raw(1_000_010).expect("fold");

        let shared = Arc::new(Shared::new(store));
        *shared.latest.lock().expect("latest lock") = Some(Sample {
            frame: frame.clone(),
            processes: Vec::new(),
        });

        let name = test_pipe_name();
        let server_name = name.clone();
        let server_shared = Arc::clone(&shared);
        let server = thread::spawn(move || serve_once(&server_name, &server_shared));

        let mut client = connect_with_retry(&name);

        write_frame(&mut client, &ClientMessage::new(Request::Ping)).expect("write ping");
        let reply: ServerMessage = read_frame(&mut client).expect("read pong");
        assert!(matches!(reply.response, Response::Pong { .. }));

        let wrong = ClientMessage {
            protocol_version: PROTOCOL_VERSION + 1,
            request: Request::Ping,
        };
        write_frame(&mut client, &wrong).expect("write bad version");
        let reply: ServerMessage = read_frame(&mut client).expect("read version error");
        match reply.response {
            Response::Error(err) => assert_eq!(err.code, ErrorCode::UnsupportedVersion),
            other => panic!("expected version error, got {other:?}"),
        }

        write_frame(&mut client, &ClientMessage::new(Request::GetSnapshot)).expect("write snapshot");
        let reply: ServerMessage = read_frame(&mut client).expect("read snapshot");
        match reply.response {
            Response::Snapshot(snapshot) => {
                assert!((snapshot.cpu.usage_percent - 42.0).abs() < 0.01);
            }
            other => panic!("expected snapshot, got {other:?}"),
        }

        let history = Request::GetHistory {
            from_ms: 900_000,
            to_ms: 1_100_000,
            resolution: HistoryResolution::Second,
        };
        write_frame(&mut client, &ClientMessage::new(history)).expect("write history");
        let reply: ServerMessage = read_frame(&mut client).expect("read history");
        match reply.response {
            Response::History(frames) => {
                assert_eq!(frames.len(), 1);
                assert_eq!(frames[0].timestamp_ms, 1_000_000);
            }
            other => panic!("expected history, got {other:?}"),
        }

        write_frame(&mut client, &ClientMessage::new(Request::ListProcessSamples))
            .expect("write process samples");
        let reply: ServerMessage = read_frame(&mut client).expect("read process samples");
        assert!(matches!(reply.response, Response::ProcessSamples(_)));

        write_frame(&mut client, &ClientMessage::new(Request::ListProcesses))
            .expect("write list processes");
        let reply: ServerMessage = read_frame(&mut client).expect("read list processes");
        match reply.response {
            Response::Processes(records) => {
                assert!(!records.is_empty(), "process list must not be empty");
                let own = records
                    .iter()
                    .find(|record| record.pid == std::process::id())
                    .expect("own process must be in the list");
                assert!(!own.image_path.is_empty());
                assert!(own.exit_code.is_none());
            }
            other => panic!("expected process list, got {other:?}"),
        }

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let listen_port = listener.local_addr().expect("listener addr").port();
        write_frame(&mut client, &ClientMessage::new(Request::ListSockets))
            .expect("write list sockets");
        let reply: ServerMessage = read_frame(&mut client).expect("read list sockets");
        match reply.response {
            Response::Sockets(sockets) => {
                let own = sockets
                    .iter()
                    .find(|socket| {
                        socket.pid == std::process::id()
                            && socket.protocol == core_ipc::SocketProtocol::Tcp
                            && socket.local.port == listen_port
                    })
                    .expect("own listening socket must be listed");
                assert_eq!(own.state, "LISTEN");
                assert_eq!(own.local.address, "127.0.0.1");
            }
            other => panic!("expected sockets, got {other:?}"),
        }
        drop(listener);

        write_frame(&mut client, &ClientMessage::new(Request::ListRules))
            .expect("write list rules");
        let reply: ServerMessage = read_frame(&mut client).expect("read list rules");
        match reply.response {
            Response::Rules(rules) => assert!(rules.validate().is_ok()),
            other => panic!("expected rules, got {other:?}"),
        }

        drop(client);
        server.join().expect("join server").expect("server result");
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn pipe_serves_multiple_simultaneous_clients() {
        let db = std::env::temp_dir().join(format!(
            "garud_pipe_multi_test_{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&db);
        let store = Store::open(&db).expect("open store");

        let frame = TelemetryFrame {
            timestamp_ms: 2_000_000,
            cpu: CpuSample {
                usage_percent: 77.0,
                package_temp_c: None,
                per_core_percent: Vec::new(),
            },
            ..TelemetryFrame::default()
        };
        store.insert_frame(&frame).expect("insert");
        store.fold_ring_to_raw(2_000_010).expect("fold");

        let shared = Arc::new(Shared::new(store));
        *shared.latest.lock().expect("latest lock") = Some(Sample {
            frame: frame.clone(),
            processes: Vec::new(),
        });

        let name = test_pipe_name();
        let server_name = name.clone();
        let server_shared = Arc::clone(&shared);
        // `accept_client_for_test` uses a DACL that also grants the object
        // owner full control, because a non-elevated test process matches only
        // `IU`, which the production DACL denies instance creation on purpose.
        let server = thread::spawn(move || {
            serve_with(&server_name, server_shared, accept_client_for_test)
        });

        // Hold every client open at the same time, so the server must keep
        // several instances alive concurrently.
        let mut clients: Vec<File> = Vec::new();
        for i in 0..8 {
            let mut client = connect_with_retry(&name);
            write_frame(&mut client, &ClientMessage::new(Request::Ping)).expect("write ping");
            let reply: ServerMessage = read_frame(&mut client).expect("read pong");
            assert!(
                matches!(reply.response, Response::Pong { .. }),
                "client {i} must get a pong"
            );
            clients.push(client);
        }

        // Every client still gets its own independent response.
        for (i, client) in clients.iter_mut().enumerate() {
            write_frame(client, &ClientMessage::new(Request::GetSnapshot)).expect("write snapshot");
            let reply: ServerMessage = read_frame(client).expect("read snapshot");
            match reply.response {
                Response::Snapshot(snapshot) => {
                    assert!((snapshot.cpu.usage_percent - 77.0).abs() < 0.01, "client {i}");
                }
                other => panic!("client {i} expected snapshot, got {other:?}"),
            }
        }
        drop(clients);

        // Ask the server to stop, then keep connecting so a blocked
        // `ConnectNamedPipe` is released and `join` cannot hang.
        shared.shutdown.store(true, Ordering::Relaxed);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !server.is_finished() && Instant::now() < deadline {
            let _ = connect(&name);
            std::thread::sleep(Duration::from_millis(20));
        }
        server.join().expect("join server");
        let _ = std::fs::remove_file(&db);
    }
}
