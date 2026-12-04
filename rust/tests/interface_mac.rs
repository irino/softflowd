//! `get_interface_mac()`: the MAC address of the capture interface, for the direction (`-H`).
use rsoftflowd::capture::get_interface_mac;

/// The interfaces of the machine whose type is Ethernet, with the address that the kernel shows.
fn ethernet_interfaces() -> Vec<(String, [u8; 6])> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let kind = std::fs::read_to_string(path.join("type")).unwrap_or_default();
        let address = std::fs::read_to_string(path.join("address")).unwrap_or_default();
        if kind.trim() != "1" {
            continue;
        }
        let octets: Vec<u8> = address
            .trim()
            .split(':')
            .filter_map(|x| u8::from_str_radix(x, 16).ok())
            .collect();
        if let Ok(mac) = <[u8; 6]>::try_from(octets) {
            found.push((entry.file_name().to_string_lossy().into_owned(), mac));
        }
    }
    found
}

#[test]
fn test_an_ethernet_interface_has_the_address_that_the_kernel_shows() {
    for (name, mac) in ethernet_interfaces() {
        assert_eq!(get_interface_mac(&name), Some(mac), "interface {name}");
    }
}

#[test]
fn test_no_address_for_the_loopback_and_for_a_name_that_is_not_an_interface() {
    // As C on Linux: the loopback is not of the type Ethernet.
    #[cfg(target_os = "linux")]
    assert_eq!(get_interface_mac("lo"), None);
    assert_eq!(get_interface_mac("no-such-if0"), None);
    assert_eq!(get_interface_mac(""), None);
}
