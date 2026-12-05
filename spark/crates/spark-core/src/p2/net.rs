// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `wasi:sockets`: defined only to refuse. CPython's and StarlingMonkey's libc import these
//! interfaces whether or not the program opens a socket (preview 1 had `sock_*` the same way), so
//! refusing them at deploy would refuse every Python program. A Spark has no network of its own:
//! creating a socket or resolving a name returns `access-denied`, which every libc reports as a
//! plain "permission denied"; HTTP goes through `wasi:http/outgoing-handler` and the gateway.
//! No socket resource can ever exist, so every socket method traps (as a stale handle would).

use super::io::{InputStream, OutputStream, Pollable};
use super::trap;
use super::wasi::sockets::{instance_network, ip_name_lookup, network, tcp, tcp_create_socket, udp, udp_create_socket};
use crate::host::Invocation;
use alloc::string::String;
use alloc::vec::Vec;
use network::{ErrorCode, IpAddress, IpAddressFamily, IpSocketAddress};
use wasmtime::component::Resource;

/// `wasi:sockets/network.network`: the capability handle `instance-network` must return.
pub struct Network;

/// Socket-like resources: never constructed (distinct types so the linker keeps WIT's distinct
/// resource types distinct).
pub enum TcpSocket {}
pub enum UdpSocket {}
pub enum IncomingDatagrams {}
pub enum OutgoingDatagrams {}
pub enum ResolveStream {}

fn no_socket() -> wasmtime::Error {
    trap("wasi:sockets: a Spark has no sockets (use fetch / wasi:http)")
}

macro_rules! refuse {
    ($( fn $name:ident(&mut self $(, $a:ident : $t:ty)*) -> $r:ty; )*) => {
        $( fn $name(&mut self $(, $a: $t)*) -> $r { $( let _ = $a; )* Err(no_socket()) } )*
    };
}

type R<T> = wasmtime::Result<Result<T, ErrorCode>>;

impl network::Host for Invocation {
    fn network_error_code(&mut self, _e: Resource<super::IoError>) -> wasmtime::Result<Option<ErrorCode>> {
        Ok(None)
    }
}

impl network::HostNetwork for Invocation {
    fn drop(&mut self, n: Resource<Network>) -> wasmtime::Result<()> {
        self.delete(n).map(|_| ())
    }
}

impl instance_network::Host for Invocation {
    fn instance_network(&mut self) -> wasmtime::Result<Resource<Network>> {
        self.push(Network)
    }
}

impl tcp_create_socket::Host for Invocation {
    fn create_tcp_socket(&mut self, _family: IpAddressFamily) -> R<Resource<TcpSocket>> {
        Ok(Err(ErrorCode::AccessDenied))
    }
}

impl udp_create_socket::Host for Invocation {
    fn create_udp_socket(&mut self, _family: IpAddressFamily) -> R<Resource<UdpSocket>> {
        Ok(Err(ErrorCode::AccessDenied))
    }
}

impl ip_name_lookup::Host for Invocation {
    fn resolve_addresses(&mut self, network: Resource<Network>, _name: String) -> R<Resource<ResolveStream>> {
        self.get(&network)?;
        Ok(Err(ErrorCode::AccessDenied))
    }
}

impl ip_name_lookup::HostResolveAddressStream for Invocation {
    refuse! {
        fn resolve_next_address(&mut self, s: Resource<ResolveStream>) -> R<Option<IpAddress>>;
        fn subscribe(&mut self, s: Resource<ResolveStream>) -> wasmtime::Result<Resource<Pollable>>;
        fn drop(&mut self, s: Resource<ResolveStream>) -> wasmtime::Result<()>;
    }
}

impl tcp::Host for Invocation {}

impl tcp::HostTcpSocket for Invocation {
    refuse! {
        fn start_bind(&mut self, s: Resource<TcpSocket>, n: Resource<Network>, a: IpSocketAddress) -> R<()>;
        fn finish_bind(&mut self, s: Resource<TcpSocket>) -> R<()>;
        fn start_connect(&mut self, s: Resource<TcpSocket>, n: Resource<Network>, a: IpSocketAddress) -> R<()>;
        fn finish_connect(&mut self, s: Resource<TcpSocket>) -> R<(Resource<InputStream>, Resource<OutputStream>)>;
        fn start_listen(&mut self, s: Resource<TcpSocket>) -> R<()>;
        fn finish_listen(&mut self, s: Resource<TcpSocket>) -> R<()>;
        fn accept(&mut self, s: Resource<TcpSocket>) -> R<(Resource<TcpSocket>, Resource<InputStream>, Resource<OutputStream>)>;
        fn local_address(&mut self, s: Resource<TcpSocket>) -> R<IpSocketAddress>;
        fn remote_address(&mut self, s: Resource<TcpSocket>) -> R<IpSocketAddress>;
        fn is_listening(&mut self, s: Resource<TcpSocket>) -> wasmtime::Result<bool>;
        fn address_family(&mut self, s: Resource<TcpSocket>) -> wasmtime::Result<IpAddressFamily>;
        fn set_listen_backlog_size(&mut self, s: Resource<TcpSocket>, v: u64) -> R<()>;
        fn keep_alive_enabled(&mut self, s: Resource<TcpSocket>) -> R<bool>;
        fn set_keep_alive_enabled(&mut self, s: Resource<TcpSocket>, v: bool) -> R<()>;
        fn keep_alive_idle_time(&mut self, s: Resource<TcpSocket>) -> R<u64>;
        fn set_keep_alive_idle_time(&mut self, s: Resource<TcpSocket>, v: u64) -> R<()>;
        fn keep_alive_interval(&mut self, s: Resource<TcpSocket>) -> R<u64>;
        fn set_keep_alive_interval(&mut self, s: Resource<TcpSocket>, v: u64) -> R<()>;
        fn keep_alive_count(&mut self, s: Resource<TcpSocket>) -> R<u32>;
        fn set_keep_alive_count(&mut self, s: Resource<TcpSocket>, v: u32) -> R<()>;
        fn hop_limit(&mut self, s: Resource<TcpSocket>) -> R<u8>;
        fn set_hop_limit(&mut self, s: Resource<TcpSocket>, v: u8) -> R<()>;
        fn receive_buffer_size(&mut self, s: Resource<TcpSocket>) -> R<u64>;
        fn set_receive_buffer_size(&mut self, s: Resource<TcpSocket>, v: u64) -> R<()>;
        fn send_buffer_size(&mut self, s: Resource<TcpSocket>) -> R<u64>;
        fn set_send_buffer_size(&mut self, s: Resource<TcpSocket>, v: u64) -> R<()>;
        fn subscribe(&mut self, s: Resource<TcpSocket>) -> wasmtime::Result<Resource<Pollable>>;
        fn shutdown(&mut self, s: Resource<TcpSocket>, t: tcp::ShutdownType) -> R<()>;
        fn drop(&mut self, s: Resource<TcpSocket>) -> wasmtime::Result<()>;
    }
}

impl udp::Host for Invocation {}

impl udp::HostUdpSocket for Invocation {
    refuse! {
        fn start_bind(&mut self, s: Resource<UdpSocket>, n: Resource<Network>, a: IpSocketAddress) -> R<()>;
        fn finish_bind(&mut self, s: Resource<UdpSocket>) -> R<()>;
        fn stream(&mut self, s: Resource<UdpSocket>, a: Option<IpSocketAddress>) -> R<(Resource<IncomingDatagrams>, Resource<OutgoingDatagrams>)>;
        fn local_address(&mut self, s: Resource<UdpSocket>) -> R<IpSocketAddress>;
        fn remote_address(&mut self, s: Resource<UdpSocket>) -> R<IpSocketAddress>;
        fn address_family(&mut self, s: Resource<UdpSocket>) -> wasmtime::Result<IpAddressFamily>;
        fn unicast_hop_limit(&mut self, s: Resource<UdpSocket>) -> R<u8>;
        fn set_unicast_hop_limit(&mut self, s: Resource<UdpSocket>, v: u8) -> R<()>;
        fn receive_buffer_size(&mut self, s: Resource<UdpSocket>) -> R<u64>;
        fn set_receive_buffer_size(&mut self, s: Resource<UdpSocket>, v: u64) -> R<()>;
        fn send_buffer_size(&mut self, s: Resource<UdpSocket>) -> R<u64>;
        fn set_send_buffer_size(&mut self, s: Resource<UdpSocket>, v: u64) -> R<()>;
        fn subscribe(&mut self, s: Resource<UdpSocket>) -> wasmtime::Result<Resource<Pollable>>;
        fn drop(&mut self, s: Resource<UdpSocket>) -> wasmtime::Result<()>;
    }
}

impl udp::HostIncomingDatagramStream for Invocation {
    refuse! {
        fn receive(&mut self, s: Resource<IncomingDatagrams>, max: u64) -> R<Vec<udp::IncomingDatagram>>;
        fn subscribe(&mut self, s: Resource<IncomingDatagrams>) -> wasmtime::Result<Resource<Pollable>>;
        fn drop(&mut self, s: Resource<IncomingDatagrams>) -> wasmtime::Result<()>;
    }
}

impl udp::HostOutgoingDatagramStream for Invocation {
    refuse! {
        fn check_send(&mut self, s: Resource<OutgoingDatagrams>) -> R<u64>;
        fn send(&mut self, s: Resource<OutgoingDatagrams>, d: Vec<udp::OutgoingDatagram>) -> R<u64>;
        fn subscribe(&mut self, s: Resource<OutgoingDatagrams>) -> wasmtime::Result<Resource<Pollable>>;
        fn drop(&mut self, s: Resource<OutgoingDatagrams>) -> wasmtime::Result<()>;
    }
}
