use std::os::unix::net::UnixListener;
use std::sync::mpsc::Sender;
use std::thread;

pub enum ControlCommand {
    Statistics { resp: Sender<String> },
    DumpFlows { resp: Sender<String> },
    Shutdown { resp: Sender<String> },
    ExpireAll { resp: Sender<String> },
    DeleteAll { resp: Sender<String> },
    Exit { resp: Sender<String> },
    DebugPlus { resp: Sender<String> },
    DebugMinus { resp: Sender<String> },
    StartGather { resp: Sender<String> },
    StopGather { resp: Sender<String> },
    SendTemplate { resp: Sender<String> },
    Timeouts { resp: Sender<String> },
    Help { resp: Sender<String> },
}

/// Makes the control socket.  A daemon does this before its fork, so that a failure is
/// written to the standard error, as C does.
///
/// Original: netsock.c (`unix_listener()`)
pub fn bind_control_socket(path: &str) -> std::io::Result<UnixListener> {
    let _ = std::fs::remove_file(path);
    UnixListener::bind(path)
}

/// Binds the control socket and starts the thread that serves it.
pub fn start_control_server(
    path: String,
    cmd_tx: Sender<ControlCommand>,
) -> std::io::Result<UnixListener> {
    let listener = bind_control_socket(&path)?;
    spawn_control_server(&listener, cmd_tx)?;
    Ok(listener)
}

/// Starts the thread that serves the control socket.  A daemon does this after its fork,
/// because a thread does not survive a fork.
pub fn spawn_control_server(
    listener: &UnixListener,
    cmd_tx: Sender<ControlCommand>,
) -> std::io::Result<()> {
    let listener_for_thread = listener.try_clone()?;
    thread::spawn(move || {
        for stream in listener_for_thread.incoming() {
            match stream {
                Ok(stream) => {
                    let cmd_tx = cmd_tx.clone();
                    thread::spawn(move || {
                        use std::io::{BufRead, BufReader, Write};
                        let mut reader = BufReader::new(&stream);
                        let mut line = String::new();
                        if reader.read_line(&mut line).is_ok() {
                            let cmd_str = line.trim();
                            let (tx, rx) = std::sync::mpsc::channel();
                            let cmd = match cmd_str {
                                "statistics" => ControlCommand::Statistics { resp: tx },
                                "dump-flows" => ControlCommand::DumpFlows { resp: tx },
                                "shutdown" => ControlCommand::Shutdown { resp: tx },
                                "expire-all" => ControlCommand::ExpireAll { resp: tx },
                                "delete-all" => ControlCommand::DeleteAll { resp: tx },
                                "exit" => ControlCommand::Exit { resp: tx },
                                "debug+" => ControlCommand::DebugPlus { resp: tx },
                                "debug-" => ControlCommand::DebugMinus { resp: tx },
                                "start-gather" => ControlCommand::StartGather { resp: tx },
                                "stop-gather" => ControlCommand::StopGather { resp: tx },
                                "send-template" => ControlCommand::SendTemplate { resp: tx },
                                "timeouts" => ControlCommand::Timeouts { resp: tx },
                                "help" => ControlCommand::Help { resp: tx },
                                _ => {
                                    let _ = (&stream).write_all(
                                        format!("Unknown control command \"{}\"\n", cmd_str)
                                            .as_bytes(),
                                    );
                                    return;
                                }
                            };
                            if cmd_tx.send(cmd).is_ok()
                                && let Ok(resp_str) = rx.recv()
                            {
                                let _ = (&stream).write_all(resp_str.as_bytes());
                            }
                        }
                    });
                }
                Err(e) => {
                    log::error!("Control server accept error: {}", e);
                    break;
                }
            }
        }
    });

    Ok(())
}

pub fn render_help() -> &'static str {
    "Valid control words are:\n\
\tdebug+ debug- delete-all dump-flows exit expire-all\n\
\tshutdown start-gather statistics stop-gather timeouts\n\
\tsend-template\n"
}
