// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `wasi:filesystem` over the deploy bundle ([`crate::vfs`]): the same read-only tree as preview
//! 1, preopened as `/`. Anything that would create or change a file → `read-only`; absolute paths
//! and `..` above the descriptor → `not-permitted`; no symlinks.

use super::io::InputStream;
use super::wasi::filesystem::{preopens, types as ft};
use super::MAX_READ_CHUNK;
use crate::host::Invocation;
use crate::vfs::{Bundle, FsError, NodeId, ROOT};
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use ft::{DescriptorFlags, DescriptorStat, DescriptorType, ErrorCode, NewTimestamp, OpenFlags, PathFlags};
use wasmtime::component::Resource;

/// `wasi:filesystem/types.descriptor`: a file or directory of the bundle.
pub struct Descriptor {
    node: NodeId,
}

/// `wasi:filesystem/types.directory-entry-stream`: children of a directory, by name.
pub struct DirStream {
    node: NodeId,
    next: usize,
}

type R<T> = wasmtime::Result<Result<T, ErrorCode>>;

fn code(e: FsError) -> ErrorCode {
    match e {
        FsError::NoEnt => ErrorCode::NoEntry,
        FsError::NotDir => ErrorCode::NotDirectory,
        FsError::NotCapable => ErrorCode::NotPermitted,
        FsError::NameTooLong => ErrorCode::NameTooLong,
        FsError::Inval => ErrorCode::Invalid,
        FsError::IlSeq => ErrorCode::IllegalByteSequence,
    }
}

fn kind(b: &Bundle, n: NodeId) -> DescriptorType {
    if b.is_dir(n) { DescriptorType::Directory } else { DescriptorType::RegularFile }
}

fn stat(b: &Bundle, n: NodeId) -> DescriptorStat {
    let t = b.mtime_ns();
    let ts = Some(ft::Datetime { seconds: t / 1_000_000_000, nanoseconds: (t % 1_000_000_000) as u32 });
    DescriptorStat {
        type_: kind(b, n),
        link_count: 1,
        size: b.size(n),
        data_access_timestamp: ts,
        data_modification_timestamp: ts,
        status_change_timestamp: ts,
    }
}

impl Invocation {
    fn node(&mut self, d: &Resource<Descriptor>) -> wasmtime::Result<NodeId> {
        Ok(self.get(d)?.node)
    }

    /// `path` relative to directory descriptor `d`.
    fn resolve_at(&mut self, d: &Resource<Descriptor>, path: &str) -> wasmtime::Result<Result<NodeId, ErrorCode>> {
        let base = self.node(d)?;
        let b = &self.wasi.bundle;
        if !b.is_dir(base) {
            return Ok(Err(ErrorCode::NotDirectory));
        }
        Ok(b.resolve(base, path.as_bytes()).map_err(code))
    }

    /// Error for an operation that would modify the tree: the base must still be a directory
    /// (the more precise error first), then `read-only`.
    fn ro_at(&mut self, d: &Resource<Descriptor>) -> wasmtime::Result<ErrorCode> {
        let base = self.node(d)?;
        Ok(if self.wasi.bundle.is_dir(base) { ErrorCode::ReadOnly } else { ErrorCode::NotDirectory })
    }

    /// Error for a write through a descriptor.
    fn ro(&mut self, d: &Resource<Descriptor>) -> wasmtime::Result<ErrorCode> {
        let n = self.node(d)?;
        Ok(if self.wasi.bundle.is_dir(n) { ErrorCode::IsDirectory } else { ErrorCode::ReadOnly })
    }
}

impl preopens::Host for Invocation {
    fn get_directories(&mut self) -> wasmtime::Result<Vec<(Resource<Descriptor>, String)>> {
        Ok(vec![(self.push(Descriptor { node: ROOT })?, "/".to_string())])
    }
}

impl ft::Host for Invocation {
    /// Stream errors here are HTTP-only; reading the bundle never fails mid-way.
    fn filesystem_error_code(&mut self, _e: Resource<super::IoError>) -> wasmtime::Result<Option<ErrorCode>> {
        Ok(None)
    }
}

impl ft::HostDescriptor for Invocation {
    fn read_via_stream(&mut self, d: Resource<Descriptor>, offset: u64) -> R<Resource<InputStream>> {
        let n = self.node(&d)?;
        let Some(data) = self.wasi.bundle.file(n).cloned() else { return Ok(Err(ErrorCode::IsDirectory)) };
        let pos = offset.min(data.len() as u64) as usize;
        // Not a child of the descriptor (as in Wasmtime's WASI): libc may close the descriptor first.
        Ok(Ok(self.push(InputStream::shared(data, pos))?))
    }

    fn write_via_stream(&mut self, d: Resource<Descriptor>, _offset: u64) -> R<Resource<super::OutputStream>> {
        Ok(Err(self.ro(&d)?))
    }

    fn append_via_stream(&mut self, d: Resource<Descriptor>) -> R<Resource<super::OutputStream>> {
        Ok(Err(self.ro(&d)?))
    }

    fn advise(&mut self, d: Resource<Descriptor>, _offset: u64, _len: u64, _advice: ft::Advice) -> R<()> {
        let n = self.node(&d)?;
        Ok(if self.wasi.bundle.is_dir(n) { Err(ErrorCode::BadDescriptor) } else { Ok(()) })
    }

    fn sync_data(&mut self, d: Resource<Descriptor>) -> R<()> {
        self.node(&d)?; // nothing is ever dirty
        Ok(Ok(()))
    }

    fn get_flags(&mut self, d: Resource<Descriptor>) -> R<DescriptorFlags> {
        self.node(&d)?;
        Ok(Ok(DescriptorFlags::READ))
    }

    fn get_type(&mut self, d: Resource<Descriptor>) -> R<DescriptorType> {
        let n = self.node(&d)?;
        Ok(Ok(kind(&self.wasi.bundle, n)))
    }

    fn set_size(&mut self, d: Resource<Descriptor>, _size: u64) -> R<()> {
        Ok(Err(self.ro(&d)?))
    }

    fn set_times(&mut self, d: Resource<Descriptor>, _a: NewTimestamp, _m: NewTimestamp) -> R<()> {
        Ok(Err(self.ro(&d)?))
    }

    fn read(&mut self, d: Resource<Descriptor>, len: u64, offset: u64) -> R<(Vec<u8>, bool)> {
        let n = self.node(&d)?;
        let Some(data) = self.wasi.bundle.file(n) else { return Ok(Err(ErrorCode::IsDirectory)) };
        let start = offset.min(data.len() as u64) as usize;
        let end = start + (data.len() - start).min(len.min(MAX_READ_CHUNK) as usize);
        Ok(Ok((data[start..end].to_vec(), end == data.len())))
    }

    fn write(&mut self, d: Resource<Descriptor>, _buf: Vec<u8>, _offset: u64) -> R<u64> {
        Ok(Err(self.ro(&d)?))
    }

    fn read_directory(&mut self, d: Resource<Descriptor>) -> R<Resource<DirStream>> {
        let n = self.node(&d)?;
        if !self.wasi.bundle.is_dir(n) {
            return Ok(Err(ErrorCode::NotDirectory));
        }
        Ok(Ok(self.push(DirStream { node: n, next: 0 })?))
    }

    fn sync(&mut self, d: Resource<Descriptor>) -> R<()> {
        self.sync_data(d)
    }

    fn create_directory_at(&mut self, d: Resource<Descriptor>, _path: String) -> R<()> {
        Ok(Err(self.ro_at(&d)?))
    }

    fn stat(&mut self, d: Resource<Descriptor>) -> R<DescriptorStat> {
        let n = self.node(&d)?;
        Ok(Ok(stat(&self.wasi.bundle, n)))
    }

    fn stat_at(&mut self, d: Resource<Descriptor>, _flags: PathFlags, path: String) -> R<DescriptorStat> {
        Ok(self.resolve_at(&d, &path)?.map(|n| stat(&self.wasi.bundle, n)))
    }

    fn set_times_at(&mut self, d: Resource<Descriptor>, _f: PathFlags, _p: String, _a: NewTimestamp, _m: NewTimestamp) -> R<()> {
        Ok(Err(self.ro_at(&d)?))
    }

    fn link_at(&mut self, d: Resource<Descriptor>, _f: PathFlags, _old: String, new_d: Resource<Descriptor>, _new: String) -> R<()> {
        self.node(&new_d)?;
        Ok(Err(self.ro_at(&d)?))
    }

    fn open_at(&mut self, d: Resource<Descriptor>, _pf: PathFlags, path: String, of: OpenFlags, flags: DescriptorFlags) -> R<Resource<Descriptor>> {
        let node = match self.resolve_at(&d, &path)? {
            Ok(n) => n,
            Err(ErrorCode::NoEntry) if of.contains(OpenFlags::CREATE) => return Ok(Err(ErrorCode::ReadOnly)),
            Err(e) => return Ok(Err(e)),
        };
        let is_dir = self.wasi.bundle.is_dir(node);
        if of.contains(OpenFlags::CREATE | OpenFlags::EXCLUSIVE) {
            return Ok(Err(ErrorCode::Exist));
        }
        let wants_write = flags.intersects(DescriptorFlags::WRITE | DescriptorFlags::MUTATE_DIRECTORY) || of.contains(OpenFlags::TRUNCATE);
        if wants_write {
            return Ok(Err(if is_dir && !flags.contains(DescriptorFlags::MUTATE_DIRECTORY) { ErrorCode::IsDirectory } else { ErrorCode::ReadOnly }));
        }
        if of.contains(OpenFlags::DIRECTORY) && !is_dir {
            return Ok(Err(ErrorCode::NotDirectory));
        }
        Ok(Ok(self.push(Descriptor { node })?))
    }

    fn readlink_at(&mut self, d: Resource<Descriptor>, path: String) -> R<String> {
        // Exists and is not a symlink: the bundle has none.
        Ok(self.resolve_at(&d, &path)?.and(Err(ErrorCode::Invalid)))
    }

    fn remove_directory_at(&mut self, d: Resource<Descriptor>, _path: String) -> R<()> {
        Ok(Err(self.ro_at(&d)?))
    }

    fn rename_at(&mut self, d: Resource<Descriptor>, _old: String, new_d: Resource<Descriptor>, _new: String) -> R<()> {
        self.node(&new_d)?;
        Ok(Err(self.ro_at(&d)?))
    }

    fn symlink_at(&mut self, d: Resource<Descriptor>, _old: String, _new: String) -> R<()> {
        Ok(Err(self.ro_at(&d)?))
    }

    fn unlink_file_at(&mut self, d: Resource<Descriptor>, _path: String) -> R<()> {
        Ok(Err(self.ro_at(&d)?))
    }

    fn is_same_object(&mut self, a: Resource<Descriptor>, b: Resource<Descriptor>) -> wasmtime::Result<bool> {
        Ok(self.node(&a)? == self.node(&b)?)
    }

    fn metadata_hash(&mut self, d: Resource<Descriptor>) -> R<ft::MetadataHashValue> {
        let n = self.node(&d)?;
        Ok(Ok(ft::MetadataHashValue { lower: Bundle::ino(n), upper: self.wasi.bundle.mtime_ns() }))
    }

    fn metadata_hash_at(&mut self, d: Resource<Descriptor>, _f: PathFlags, path: String) -> R<ft::MetadataHashValue> {
        let mtime = self.wasi.bundle.mtime_ns();
        Ok(self.resolve_at(&d, &path)?.map(|n| ft::MetadataHashValue { lower: Bundle::ino(n), upper: mtime }))
    }

    fn drop(&mut self, d: Resource<Descriptor>) -> wasmtime::Result<()> {
        self.delete(d).map(|_| ())
    }
}

impl ft::HostDirectoryEntryStream for Invocation {
    fn read_directory_entry(&mut self, s: Resource<DirStream>) -> R<Option<ft::DirectoryEntry>> {
        let (node, next) = {
            let st = self.get(&s)?;
            (st.node, st.next)
        };
        let b = &self.wasi.bundle;
        let Some(&child) = b.children(node).get(next) else { return Ok(Ok(None)) };
        let entry = ft::DirectoryEntry { type_: kind(b, child), name: b.name(child).to_string() };
        self.get_mut(&s)?.next += 1;
        Ok(Ok(Some(entry)))
    }

    fn drop(&mut self, s: Resource<DirStream>) -> wasmtime::Result<()> {
        self.delete(s).map(|_| ())
    }
}
