use std::net::Ipv4Addr;
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
};
use windows::Win32::Networking::WinSock::AF_INET;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpListenerEntry {
    pub local_ip: Ipv4Addr,
    pub local_port: u16,
    pub pid: u32,
}

pub fn list_ipv4_tcp_listeners() -> Result<Vec<TcpListenerEntry>, String> {
    let mut size: u32 = 0;

    // First call queries the required buffer size.
    let first = unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            u32::from(AF_INET.0),
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if first != ERROR_INSUFFICIENT_BUFFER.0 && first != NO_ERROR.0 {
        return Err(format!(
            "No se pudo consultar la tabla TCP de Windows (código {first})."
        ));
    }

    let mut buffer = vec![0u8; size as usize];
    let second = unsafe {
        GetExtendedTcpTable(
            Some(buffer.as_mut_ptr().cast()),
            &mut size,
            false,
            u32::from(AF_INET.0),
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if second != NO_ERROR.0 {
        return Err(format!(
            "No se pudo leer la tabla TCP de Windows (código {second})."
        ));
    }

    let table_ptr = buffer.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
    let count = unsafe { (*table_ptr).dwNumEntries as usize };
    let rows_ptr = unsafe { std::ptr::addr_of!((*table_ptr).table).cast::<MIB_TCPROW_OWNER_PID>() };

    let mut entries = Vec::with_capacity(count);
    for idx in 0..count {
        let row = unsafe { *rows_ptr.add(idx) };
        let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
        let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
        entries.push(TcpListenerEntry {
            local_ip,
            local_port,
            pid: row.dwOwningPid,
        });
    }

    Ok(entries)
}

/// Returns the PID listening on `(ip, port)` or `0.0.0.0:port` (which also conflicts on Windows).
pub fn find_conflicting_listener_pid(ip: Ipv4Addr, port: u16) -> Result<Option<u32>, String> {
    let listeners = list_ipv4_tcp_listeners()?;
    Ok(listeners
        .into_iter()
        .find(|entry| {
            entry.local_port == port
                && (entry.local_ip == ip || entry.local_ip == Ipv4Addr::UNSPECIFIED)
        })
        .map(|entry| entry.pid))
}

/// Returns true only if `expected_pid` is actively listening on `(ip, port)`.
pub fn is_port_owned_by_pid(ip: Ipv4Addr, port: u16, expected_pid: u32) -> Result<bool, String> {
    let listeners = list_ipv4_tcp_listeners()?;
    Ok(listeners
        .into_iter()
        .any(|entry| entry.local_ip == ip && entry.local_port == port && entry.pid == expected_pid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn detects_owned_tcp_listener_pid() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback");
        let port = listener.local_addr().expect("local_addr").port();
        let my_pid = std::process::id();

        assert!(
            is_port_owned_by_pid(Ipv4Addr::LOCALHOST, port, my_pid).expect("query tcp table"),
            "El puerto recién abierto debe pertenecer al proceso actual"
        );
        assert_eq!(
            find_conflicting_listener_pid(Ipv4Addr::LOCALHOST, port).expect("find listener"),
            Some(my_pid)
        );

        drop(listener);
        assert!(
            !is_port_owned_by_pid(Ipv4Addr::LOCALHOST, port, my_pid).expect("query after drop"),
            "El puerto debe quedar libre al cerrar el socket"
        );
    }
}
