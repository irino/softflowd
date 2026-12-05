# C and Rust functions: correspondence

Each function of the C sources in the top-level directory (without `softflowctl.c`, `softflowd_collector.c` and `compat/`, found with `ctags`) and the function of `rust/src/` that does its work. The Rust names follow the C names where the structure is the same; the rest is listed with the reason. The `Original:` lines in the doc comments of the Rust source name the C function.

| | Meaning | Count |
|---|---|---|
| `=` | Same name | 49 |
| `~` | Different name, same work | 47 |
| `X` | Folded into other code or replaced by the language or a crate; no function of its own | 38 |
| `N` | Not needed in Rust | 2 |

| C file | C function | Class | Rust | Note |
|---|---|---|---|---|
| `capture.c` | `get_interface_mac` | `=` | `capture.rs` |  |
| `capture.c` | `flow_cb` | `=` | `capture.rs` |  |
| `capture.c` | `pcap_memcpy` | `X` | capture.rs (capture thread, `PacketEvent` channel) | always on in Rust, not only with -M (D57) |
| `capture.c` | `process_packet_loop` | `X` | capture.rs (capture thread, `PacketEvent` channel) | always on in Rust, not only with -M (D57) |
| `capture.c` | `wait_for_packet_loop_idle` | `X` | capture.rs (capture thread, `PacketEvent` channel) | always on in Rust, not only with -M (D57) |
| `capture.c` | `setup_packet_capture` | `=` | `capture.rs` |  |
| `control.c` | `accept_control` | `X` | bin/rsoftflowd.rs (main loop, `ControlCommand`) | the socket thread is control.rs:spawn_control_server; the commands are run in the main loop |
| `control.c` | `unix_listener` | `~` | `control.rs:bind_control_socket` |  |
| `convtime.c` | `convtime` | `~` | `opts.rs:parse_duration` |  |
| `daemon.c` | `daemon` | `~` | `bin/rsoftflowd.rs:daemonize_and_init_log` | C builds it only when libc has no daemon(3) |
| `daemon_setup.c` | `sighand_graceful_shutdown` | `~` | `daemon_setup.rs:register_signals` |  |
| `daemon_setup.c` | `sighand_log_stats` | `~` | `daemon_setup.rs:register_signals` |  |
| `daemon_setup.c` | `sighand_hup` | `~` | `daemon_setup.rs:register_signals` |  |
| `daemon_setup.c` | `sighand_other` | `N` |  | C logs and exits on SIGSEGV; Rust has none: it needs unsafe (D59) |
| `daemon_setup.c` | `drop_privs` | `~` | `daemon_setup.rs:drop_privileges` |  |
| `daemon_setup.c` | `connect_ntopng_destinations` | `~` | `netsock.rs:setup_export_targets` |  |
| `expire.c` | `flow_update_expiry` | `~` | `expire.rs:update_flow_expiry` |  |
| `expire.c` | `next_expire` | `=` | `expire.rs` |  |
| `expire.c` | `check_expired` | `~` | `expire.rs:scan_expiries` |  |
| `expire.c` | `force_expire` | `=` | `expire.rs` |  |
| `expire.c` | `delete_all_flows` | `X` | bin/rsoftflowd.rs (`ControlCommand::DeleteAll`) | written inline: clears `flows`, `expiries`, `flow_slots` |
| `export.c` | `hton` | `X` |  | `to_be_bytes()` |
| `export.c` | `enc_zero` | `=` | `exporter/export.rs` |  |
| `export.c` | `enc_flowStartMicroSeconds` | `=` | `exporter/export.rs` |  |
| `export.c` | `enc_flowEndMicroSeconds` | `=` | `exporter/export.rs` |  |
| `export.c` | `enc_interfaceName` | `=` | `exporter/export.rs` |  |
| `export.c` | `EXPORT_ENC_HTON` | `X` | `exporter/export.rs:enc_*` | a macro in C that makes the enc_* functions; plain functions in Rust |
| `export.c` | `enc_originalExporterAddress` | `X` | `exporter/export_template.rs:put_templates` | same body as enc_exporterAddress in C; Rust writes the option record in export_template.rs with write_exporter_address() |
| `export.c` | `enc_ipVersion` | `=` | `exporter/export.rs` |  |
| `export.c` | `enc_flowDirection` | `=` | `exporter/export.rs` |  |
| `export.c` | `export_emit_group_enc` | `~` | `exporter/export.rs:emit_group` |  |
| `export_common.c` | `ipfix_init_fields` | `X` | `exporter/export_template.rs:build_templates` |  |
| `export_common.c` | `conv_unix_to_ntp` | `=` | `exporter/export_common.rs` |  |
| `export_common.c` | `conv_ntp_to_unix` | `X` | `exporter/psamp.rs:parse_psamp_datagram` | inline (see the comment at psamp.rs:219) |
| `export_common.c` | `ipfix_flow_direction` | `=` | `exporter/export_common.rs` |  |
| `export_common.c` | `ipfix_flow_to_template_index` | `=` | `exporter/export_common.rs` |  |
| `export_common.c` | `export_build_flow_header` | `=` | `exporter/export_common.rs` |  |
| `export_common.c` | `ipfix_set_max_l4_payload_size` | `=` | `exporter/export_common.rs` |  |
| `export_common.c` | `ipfix_get_max_l4_payload_size` | `=` | `exporter/export_common.rs` |  |
| `export_common.c` | `ipfix_resend_template` | `=` | `exporter/export_common.rs` |  |
| `export_common.c` | `valuate_icmp` | `=` | `exporter/export_common.rs` |  |
| `export_common.c` | `send_ipfix_flows` | `=` | `exporter/export_common.rs` |  |
| `export_common.c` | `send_netflow_v9` | `=` | `exporter/export_common.rs` |  |
| `export_common.c` | `send_ipfix` | `=` | `exporter/export_common.rs` |  |
| `export_common.c` | `send_ipfix_bi` | `=` | `exporter/export_common.rs` |  |
| `export_fixed.c` | `send_fixed_packet` | `=` | `exporter/export_fixed.rs` |  |
| `export_fixed.c` | `send_fixed_flow` | `=` | `exporter/export_fixed.rs` |  |
| `export_fixed.c` | `send_netflow_v1` | `=` | `exporter/export_fixed.rs` |  |
| `export_fixed.c` | `send_netflow_v5` | `=` | `exporter/export_fixed.rs` |  |
| `export_template.c` | `ipfix_init_option` | `~` | `exporter/export_template.rs:put_templates` |  |
| `export_template.c` | `ipfix_send_option` | `~` | `exporter/export_template.rs:put_templates` |  |
| `export_template.c` | `ipfix_init_template_fields` | `X` | `exporter/export_template.rs:build_templates` | the templates are built as Rust values |
| `export_template.c` | `ipfix_init_template_time` | `X` | `exporter/export_template.rs:build_templates` | the templates are built as Rust values |
| `export_template.c` | `ipfix_init_template_unity` | `X` | `exporter/export_template.rs:build_templates` | the templates are built as Rust values |
| `export_template.c` | `ipfix_init_templates` | `~` | `exporter/export_template.rs:build_templates` |  |
| `export_template.c` | `ipfix_memcpy_template` | `X` | `exporter/export_template.rs:build_templates` | the templates are built as Rust values |
| `export_template.c` | `ipfix_flow_to_flowset` | `~` | `exporter/export_common.rs:send_ipfix_flows` |  |
| `export_template.c` | `ipfix_init_exporter` | `X` | `exporter/export_template.rs:build_templates` | the templates are built as Rust values |
| `export_template.c` | `ipfix_put_templates` | `~` | `exporter/export_template.rs:put_templates` |  |
| `export_template.c` | `ipfix_template_set_id` | `X` | `exporter/export_template.rs:build_templates` | the templates are built as Rust values |
| `flow.c` | `flow_compare` | `X` | flow.rs:FlowTracker (`HashMap`, `BTreeMap`) | no tree or freelist in Rust |
| `flow.c` | `expiry_compare` | `X` | flow.rs:FlowTracker (`HashMap`, `BTreeMap`) | no tree or freelist in Rust |
| `flow.c` | `flow_hash` | `~` | `flow.rs:hash` |  |
| `flow.c` | `flow_lookup_name` | `~` | `flow.rs:name` |  |
| `flow.c` | `flow_table_init` | `~` | `flow.rs:set_flow_lookup` |  |
| `flow.c` | `flow_index` | `~` | `flow.rs:hash_index` |  |
| `flow.c` | `flow_table_find` | `X` | flow.rs:FlowTracker (`HashMap`, `BTreeMap`) | no tree or freelist in Rust |
| `flow.c` | `flow_table_insert` | `X` | flow.rs:FlowTracker (`HashMap`, `BTreeMap`) | no tree or freelist in Rust |
| `flow.c` | `flow_table_remove` | `X` | flow.rs:FlowTracker (`HashMap`, `BTreeMap`) | no tree or freelist in Rust |
| `flow.c` | `flow_table_report` | `=` | `flow.rs` |  |
| `flow.c` | `flow_table_usage` | `~` | `flow.rs:table_usage` |  |
| `flow.c` | `flow_get` | `X` | flow.rs:FlowTracker (`HashMap`, `BTreeMap`) | no tree or freelist in Rust |
| `flow.c` | `flow_put` | `X` | flow.rs:FlowTracker (`HashMap`, `BTreeMap`) | no tree or freelist in Rust |
| `flow.c` | `expiry_get` | `X` | flow.rs:FlowTracker (`HashMap`, `BTreeMap`) | no tree or freelist in Rust |
| `flow.c` | `expiry_put` | `X` | flow.rs:FlowTracker (`HashMap`, `BTreeMap`) | no tree or freelist in Rust |
| `flow.c` | `init_flowtrack` | `~` | `flow.rs:new` |  |
| `format.c` | `format_time` | `=` | `format.rs` |  |
| `format.c` | `format_flow` | `=` | `format.rs` |  |
| `format.c` | `format_flow_brief` | `=` | `format.rs` |  |
| `freelist.c` | `freelist_init` | `X` |  | Rust allocates with `Vec`/`HashMap` |
| `freelist.c` | `freelist_grow` | `X` |  | Rust allocates with `Vec`/`HashMap` |
| `freelist.c` | `freelist_get` | `X` |  | Rust allocates with `Vec`/`HashMap` |
| `freelist.c` | `freelist_put` | `X` |  | Rust allocates with `Vec`/`HashMap` |
| `log.c` | `loginit` | `~` | bin/rsoftflowd.rs:daemonize_and_init_log (`log` crate, syslog) |  |
| `log.c` | `logit` | `~` | bin/rsoftflowd.rs:daemonize_and_init_log (`log` crate, syslog) |  |
| `netsock.c` | `recvsock` | `=` | `netsock.rs` |  |
| `netsock.c` | `bind_device` | `X` | `netsock.rs:setup_export_targets` | `socket2` `bind_device()` |
| `netsock.c` | `connsock` | `=` | `netsock.rs` |  |
| `ntopng.c` | `connect_ntopng` | `~` | `netsock.rs:setup_export_targets` |  |
| `ntopng.c` | `close_ntopng` | `~` | `netsock.rs:setup_export_targets` |  |
| `ntopng.c` | `tlv_init` | `X` | `exporter/ntopng.rs:send_ntopng_message` | the payload is a `Vec<u8>` |
| `ntopng.c` | `tlv_put_be` | `=` | `exporter/ntopng.rs` |  |
| `ntopng.c` | `tlv_uint_bytes` | `=` | `exporter/ntopng.rs` |  |
| `ntopng.c` | `tlv_uint_type` | `=` | `exporter/ntopng.rs` |  |
| `ntopng.c` | `tlv_put_uint` | `=` | `exporter/ntopng.rs` |  |
| `ntopng.c` | `tlv_put_string` | `=` | `exporter/ntopng.rs` |  |
| `ntopng.c` | `tlv_end_record` | `=` | `exporter/ntopng.rs` |  |
| `ntopng.c` | `add_tlv_flow` | `=` | `exporter/ntopng.rs` |  |
| `ntopng.c` | `send_ntopng_message` | `=` | `exporter/ntopng.rs` |  |
| `ntopng.c` | `send_ntopng` | `=` | `exporter/ntopng.rs` |  |
| `options.c` | `argv_join` | `X` | opts.rs (`bpf_expression: Vec<String>`) |  |
| `options.c` | `usage` | `~` | opts.rs:parse_args_or_exit, usage.rs:usage_text |  |
| `options.c` | `die_usage` | `=` | `usage.rs` |  |
| `options.c` | `set_timeout` | `~` | opts.rs:apply_timeouts, opts.rs:parse_duration |  |
| `options.c` | `parse_hostport` | `~` | `cli_errors.rs:validate_hostport` |  |
| `options.c` | `parse_hostports` | `~` | `netsock.rs:setup_export_targets` |  |
| `options.c` | `parse_int_arg` | `~` | `opts.rs:parse_pcap_buffer_size` |  |
| `options.c` | `parse_version_arg` | `X` | opts.rs (clap `value_parser` of -v) |  |
| `options.c` | `parse_ifindex` | `~` | `opts.rs:parse_interface_spec` |  |
| `options.c` | `parse_mac_address` | `=` | `opts.rs` |  |
| `options.c` | `parse_command_line` | `~` | opts.rs:parse_args_or_exit, cli_errors.rs:parse_daemon_args_or_exit | clap replaces getopt_long |
| `packet.c` | `transport_to_flowrec` | `X` | packet_parser.rs:parse_packet, parse_eth | Rust parses the packet in one place |
| `packet.c` | `ipv4_to_flowrec` | `X` | packet_parser.rs:parse_packet, parse_eth | Rust parses the packet in one place |
| `packet.c` | `ipv6_to_flowrec` | `X` | packet_parser.rs:parse_packet, parse_eth | Rust parses the packet in one place |
| `packet.c` | `ether_to_flowrec` | `X` | packet_parser.rs:parse_packet, parse_eth | Rust parses the packet in one place |
| `packet.c` | `flow_swap_directions` | `~` | `flow.rs:canonical` |  |
| `packet.c` | `process_packet` | `~` | capture.rs:process_parsed_packet, process_valid_parsed_packet | Rust `process_packet` is the `flow_cb` of C (renamed in 0016) |
| `packet.c` | `datalink_check` | `~` | `packet_parser.rs:datalink_supported` |  |
| `psamp.c` | `psamp_init_template` | `~` | `exporter/psamp.rs:write_psamp_template` |  |
| `psamp.c` | `send_psamp` | `=` | `exporter/psamp.rs` |  |
| `psamp.c` | `recv_psamp` | `~` | capture.rs:spawn_psamp_receiver, exporter/psamp.rs:parse_psamp_datagram |  |
| `sender.c` | `wait_for_export_threads` | `~` | `exporter/export_worker.rs:finish` |  |
| `sender.c` | `threaded_send` | `~` | exporter/export_worker.rs:spawn (the loop of the thread) | one thread for all the exports (D57) |
| `sender.c` | `send_threaded` | `~` | `exporter/export_worker.rs:submit` | the flows are moved, not copied (D57) |
| `sender.c` | `lookup_netflow_sender` | `X` | `exporter/mod.rs:send_flows` | a `match` on the version |
| `sender.c` | `timeval_sub_ms` | `~` | `common.rs:sub_ms` |  |
| `sender.c` | `send_multi_destinations` | `=` | `exporter/mod.rs` |  |
| `softflowd.c` | `main` | `=` | bin/rsoftflowd.rs (also rsoftflowctl.rs, rsoftflowd_collector.rs) |  |
| `stats.c` | `update_statistic` | `~` | `common.rs:update` |  |
| `stats.c` | `update_statistics` | `=` | `stats.rs` |  |
| `stats.c` | `update_expiry_stats` | `~` | `stats.rs:update_statistics` |  |
| `stats.c` | `statistics` | `~` | `stats.rs:render_statistics_body` |  |
| `stats.c` | `dump_flows` | `~` | `stats.rs:render_dump_flows` |  |
| `stats.c` | `print_timeouts` | `~` | `stats.rs:render_timeouts` |  |
| `export.c` | `enc_exporterAddress` | `=` | `exporter/export.rs` | shares write_exporter_address() with the option record; the function itself has no caller |
| `format.c` | `dump_packet` | `N` |  | defined, but C never calls it |

The functions that `export.c` makes with the macro `EXPORT_ENC_HTON` (`enc_*`) are plain functions of the same names in `exporter/export.rs`.  Functions of Rust with no C counterpart are the collector (`collector.rs`), the clap helpers and the tests.
