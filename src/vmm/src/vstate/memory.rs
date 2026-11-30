// Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::io::{Seek, SeekFrom};
use std::ops::{Deref, Range};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};

use bitvec::vec::BitVec;
use kvm_bindings::{KVM_MEM_LOG_DIRTY_PAGES, kvm_userspace_memory_region};
use serde::{Deserialize, Serialize};
pub use vm_memory::bitmap::{AtomicBitmap, BS, Bitmap, BitmapSlice};
pub use vm_memory::mmap::MmapRegionBuilder;
use vm_memory::mmap::{MmapRegionError, NewBitmap};
pub use vm_memory::{
    Address, ByteValued, Bytes, FileOffset, GuestAddress, GuestMemoryRegion, GuestUsize,
    MemoryRegionAddress, MmapRegion, address,
};
use vm_memory::{
    GuestMemoryBackend, GuestMemoryError, GuestMemoryRegionBytes, VolatileSlice, WriteVolatile,
};

use crate::arch::host_page_size;
use crate::logger::error;
use crate::utils::{mib_to_bytes, u64_to_usize};
use crate::vmm_config::machine_config::HugePageConfig;
use crate::vstate::vm::{KvmVm, VmError};
use crate::{DirtyBitmap, align_down, align_up, warn_unrestricted};

/// Type of GuestMemoryMmap.
pub type GuestMemoryMmap = vm_memory::GuestRegionCollection<GuestRegionMmapExt>;

/// Maximum number of coalesced dirty extents before falling back to a single
/// whole-slot `MADV_DONTNEED`.
///
/// Empirically chosen on a 512 MiB `MAP_PRIVATE` file-backed guest mapping:
/// coalesced per-extent `MADV_DONTNEED` stays under ~720 us up to 256 extents
/// while preserving clean page-table entries, whereas highly fragmented dirty
/// sets (>256 extents) are faster to discard in one whole-slot `madvise`
/// without requiring `process_madvise` in the seccomp policy.
pub const MADV_EXTENT_THRESHOLD: usize = 256;

/// Disjoint page-aligned copy/zero revert task executed by a paused vCPU worker or VMM thread.
#[derive(Debug, Clone, Copy)]
pub struct MemoryRevertCopyTask {
    /// Source pointer in `ReadOnlyBackingView`, or null when zeroing via `write_bytes(0)`.
    pub src_ptr: *const u8,
    /// Destination pointer in `RawGuestRegionMmap`.
    pub dst_ptr: *mut u8,
    /// Byte length (multiple of host page size).
    pub len: usize,
}

/// Shared batch of disjoint copy/zero revert tasks distributed across workers during rollback.
#[derive(Debug)]
pub struct MemoryRevertBatch {
    /// Disjoint page-aligned tasks covering small/medium file-backed dirty extents.
    pub tasks: Vec<MemoryRevertCopyTask>,
}

// SAFETY: Every `MemoryRevertCopyTask` references a strictly disjoint destination subrange of
// `RawGuestRegionMmap` and an immutable `ReadOnlyBackingView`, while all vCPUs are paused and
// joined before `Vmm::rollback` touches dirty logs, returns, or resumes guest execution.
unsafe impl Send for MemoryRevertBatch {}
// SAFETY: See above; tasks are partitioned into disjoint sub-slices per worker thread.
unsafe impl Sync for MemoryRevertBatch {}

/// A contiguous sub-slice of a shared [`MemoryRevertBatch`] assigned to one vCPU worker thread.
#[derive(Debug, Clone)]
pub struct MemoryRevertSlice {
    /// Shared task batch.
    pub batch: Arc<MemoryRevertBatch>,
    /// Inclusive start task index.
    pub start: usize,
    /// Exclusive end task index.
    pub end: usize,
}

/// Executes a slice of disjoint [`MemoryRevertCopyTask`] items in place.
pub(crate) fn execute_revert_copy_tasks(tasks: &[MemoryRevertCopyTask]) {
    for task in tasks {
        if task.src_ptr.is_null() {
            // SAFETY: vCPUs are paused; `dst_ptr..dst_ptr + len` is a valid, disjoint
            // page-aligned slice inside `RawGuestRegionMmap`.
            unsafe {
                std::ptr::write_bytes(task.dst_ptr, 0, task.len);
            }
        } else {
            // SAFETY: vCPUs are paused; `src_ptr` and `dst_ptr` are valid disjoint mappings
            // of at least `len` bytes.
            unsafe {
                std::ptr::copy_nonoverlapping(task.src_ptr, task.dst_ptr, task.len);
            }
        }
    }
}

fn partition_copy_tasks_for_workers(
    tasks: &[MemoryRevertCopyTask],
    worker_vcpus: usize,
    madv_bytes: usize,
    page_size: usize,
) -> (Vec<(usize, usize)>, (usize, usize)) {
    let n = tasks.len();
    if n == 0 {
        return (Vec::new(), (0, 0));
    }
    let total_bytes: usize = tasks.iter().map(|t| t.len).sum();
    if worker_vcpus == 0 || n < 2 || total_bytes < 128 * page_size {
        return (Vec::new(), (0, n));
    }

    // Weight `madv_bytes` against user-space copy work (~2 us/MiB for `MADV_DONTNEED` vs
    // ~50 us/MiB for `memcpy`/`write_bytes`) so the VMM thread finishes `madvise_dontneed_batch`
    // + its copy share around the same time the vCPU workers finish copying.
    let madv_credit_bytes = if madv_bytes > 0 {
        16 * page_size + madv_bytes / 32
    } else {
        0
    };
    let vmm_target_bytes = total_bytes.saturating_sub(madv_credit_bytes) / (worker_vcpus + 1);
    let vcpu_total_bytes = total_bytes.saturating_sub(vmm_target_bytes);

    let mut vcpu_ranges = Vec::with_capacity(worker_vcpus);
    let mut cursor = 0usize;
    let per_vcpu_target = vcpu_total_bytes.div_ceil(worker_vcpus);

    for _ in 0..worker_vcpus {
        if cursor >= n {
            break;
        }
        let start = cursor;
        let mut acc = 0usize;
        while cursor < n {
            acc += tasks[cursor].len;
            cursor += 1;
            if acc >= per_vcpu_target {
                break;
            }
        }
        vcpu_ranges.push((start, cursor));
    }

    (vcpu_ranges, (cursor, n))
}

/// Issues `MADV_DONTNEED` across `iovecs`, preferring Linux's batched `process_madvise(PIDFD_SELF)`
/// syscall (chunked to `UIO_MAXIOV = 1024`) and transparently falling back to per-range `madvise`
/// on kernels without `PIDFD_SELF` support. Returns `true` if `process_madvise` handled the batch.
fn madvise_dontneed_batch(iovecs: &[libc::iovec]) -> Result<bool, MemoryError> {
    if iovecs.is_empty() {
        return Ok(true);
    }
    if iovecs.len() == 1 {
        let iov = iovecs[0];
        // SAFETY: caller guarantees `iov` points to a valid page-aligned guest memory subrange
        // while vCPUs are paused.
        let ret = unsafe { libc::madvise(iov.iov_base, iov.iov_len, libc::MADV_DONTNEED) };
        if ret < 0 {
            return Err(MemoryError::Madvise(io::Error::last_os_error()));
        }
        return Ok(true);
    }

    const PIDFD_SELF: libc::c_int = -10000;
    const IOV_MAX: usize = 1024;
    let mut used_pmadv = true;

    for chunk in iovecs.chunks(IOV_MAX) {
        let mut remaining = chunk;
        while !remaining.is_empty() {
            // SAFETY: `remaining` contains valid page-aligned guest memory ranges while vCPUs are
            // paused; `PIDFD_SELF` targets the current process.
            let ret = unsafe {
                libc::syscall(
                    libc::SYS_process_madvise,
                    PIDFD_SELF,
                    remaining.as_ptr(),
                    remaining.len(),
                    libc::MADV_DONTNEED,
                    0u32,
                )
            };
            if ret >= 0 {
                let mut done_bytes = usize::try_from(ret).unwrap_or(0);
                let mut advanced = 0usize;
                while advanced < remaining.len() && done_bytes >= remaining[advanced].iov_len {
                    done_bytes -= remaining[advanced].iov_len;
                    advanced += 1;
                }
                if advanced == remaining.len() {
                    break;
                }
                if advanced > 0 {
                    remaining = &remaining[advanced..];
                    if done_bytes > 0 {
                        // Partial progress inside `remaining[0]`; finish `remaining[0]` directly.
                        let iov = remaining[0];
                        // SAFETY: `done_bytes < iov.iov_len` and page-aligned from kernel return.
                        let r2 = unsafe {
                            libc::madvise(
                                iov.iov_base.cast::<u8>().add(done_bytes).cast(),
                                iov.iov_len - done_bytes,
                                libc::MADV_DONTNEED,
                            )
                        };
                        if r2 < 0 {
                            return Err(MemoryError::Madvise(io::Error::last_os_error()));
                        }
                        remaining = &remaining[1..];
                    }
                    continue;
                }
            } else {
                let err = io::Error::last_os_error();
                let raw = err.raw_os_error();
                if !matches!(
                    raw,
                    Some(libc::ENOSYS | libc::EBADF | libc::EINVAL | libc::EPERM)
                ) {
                    return Err(MemoryError::Madvise(err));
                }
            }
            // Fallback to per-range `madvise` when `process_madvise(PIDFD_SELF)` is unsupported.
            used_pmadv = false;
            for iov in remaining {
                // SAFETY: caller guarantees `iov` points to a valid page-aligned guest range.
                let r = unsafe { libc::madvise(iov.iov_base, iov.iov_len, libc::MADV_DONTNEED) };
                if r < 0 {
                    return Err(MemoryError::Madvise(io::Error::last_os_error()));
                }
            }
            break;
        }
    }
    Ok(used_pmadv)
}

/// Coalesces set bits in a page-granularity dirty `bitmap` into contiguous
/// `(start_page, page_count)` extents, clamped to `num_pages`.
pub fn coalesce_dirty_extents(bitmap: &[u64], num_pages: usize) -> Vec<(usize, usize)> {
    let mut extents: Vec<(usize, usize)> = Vec::new();
    let mut cur_start: Option<usize> = None;
    let mut cur_len: usize = 0;

    for (word_idx, &raw_word) in bitmap.iter().enumerate() {
        let base_page = word_idx * 64;
        if base_page >= num_pages {
            break;
        }
        let valid_bits = (num_pages - base_page).min(64);
        let mask = if valid_bits == 64 {
            u64::MAX
        } else {
            (1u64 << valid_bits) - 1
        };
        let word = raw_word & mask;

        if word == 0 {
            if let Some(start) = cur_start.take() {
                extents.push((start, cur_len));
                cur_len = 0;
            }
            continue;
        }
        if word == u64::MAX && valid_bits == 64 {
            if cur_start.is_none() {
                cur_start = Some(base_page);
            }
            cur_len += 64;
            continue;
        }

        let mut bit_offset = 0usize;
        while bit_offset < valid_bits {
            let shifted = word >> bit_offset;
            if shifted == 0 {
                if let Some(start) = cur_start.take() {
                    extents.push((start, cur_len));
                    cur_len = 0;
                }
                break;
            }
            let zeros = shifted.trailing_zeros() as usize;
            if zeros > 0 {
                if let Some(start) = cur_start.take() {
                    extents.push((start, cur_len));
                    cur_len = 0;
                }
                bit_offset += zeros;
                if bit_offset >= valid_bits {
                    break;
                }
            }
            let ones_shifted = word >> bit_offset;
            let ones = ((!ones_shifted).trailing_zeros() as usize).min(valid_bits - bit_offset);
            if cur_start.is_none() {
                cur_start = Some(base_page + bit_offset);
            }
            cur_len += ones;
            bit_offset += ones;
            if bit_offset < valid_bits {
                // Followed by at least one zero bit within this word; close the run.
                if let Some(start) = cur_start.take() {
                    extents.push((start, cur_len));
                    cur_len = 0;
                }
            }
        }
    }

    if let Some(start) = cur_start {
        extents.push((start, cur_len));
    }

    extents
}

/// The alignment used to allocate guest memory.
/// Chosen to enable optimizations on host kernel, e.g. allow huge pages at the beginning of the
/// memory space.
const GUEST_MEMORY_ALIGNMENT: usize = mib_to_bytes(2);
/// A mask to extract mmap's flags related to HUGETLB
const HUGETLB_FLAG_MASK: libc::c_int = libc::MAP_HUGETLB | (0x3F << libc::MAP_HUGE_SHIFT);

/// Errors associated with dumping guest memory to file.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum MemoryError {
    /// Cannot dump memory: {0}
    WriteMemory(GuestMemoryError),
    /// Cannot create mmap region: {0}
    MmapRegionError(MmapRegionError),
    /// Cannot create guest memory
    VmMemoryError,
    /// Cannot create memfd: {0}
    Memfd(memfd::Error),
    /// Cannot resize memfd file: {0}
    MemfdSetLen(std::io::Error),
    /// Total sum of memory regions exceeds largest possible file offset
    OffsetTooLarge,
    /// Memory region has zero size
    ZeroSize,
    /// Guest memory size of {0} bytes exceeds the architectural maximum of {1} bytes
    GuestMemoryTooLarge(usize, usize),
    /// Memory region has zero slots
    ZeroSlots,
    /// Memory region of {region_size} bytes is not evenly divisible into {slot_count} slots
    Unaligned {
        /// Region size in bytes.
        region_size: u64,
        /// Number of slots declared in the snapshot.
        slot_count: usize,
    },
    /// Error protecting memory slot: {0}
    Mprotect(std::io::Error),
    /// Error calling madvise: {0}
    Madvise(std::io::Error),
    /// Size too large for i64 conversion
    SlotSizeTooLarge,
    /// Seek error: {0}
    SeekError(std::io::Error),
    /// Volatile memory error: {0}
    VolatileMemoryError(vm_memory::VolatileMemoryError),
}

impl From<vm_memory::VolatileMemoryError> for MemoryError {
    fn from(e: vm_memory::VolatileMemoryError) -> Self {
        MemoryError::VolatileMemoryError(e)
    }
}

/// Type of the guest region
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum GuestRegionType {
    /// Guest DRAM
    Dram,
    /// Hotpluggable memory
    Hotpluggable,
}

/// A region of guest memory. Unmapped on drop.
/// This struct doesn't provide any facility to access the memory or read its properties, see
/// [GuestRegionMmap].
#[derive(Debug)]
struct RawGuestRegionMmap {
    mmap_address: *mut u8,
    mmap_size: usize,
}

impl RawGuestRegionMmap {
    /// Allocates a `PROT_NONE` region of memory, aligned to [`GUEST_MEMORY_ALIGNMENT`] (2 MiB).
    ///
    /// To actually use the memory, callers must either re-map it (e.g. with `MAP_FIXED`) or use
    /// [`Self::allocate`] which does this automatically.
    ///
    /// # Size rounding
    ///
    /// The returned `mmap_size` may be **larger** than `requested_size`: it is rounded up to the
    /// nearest multiple of the page size used for the mapping. For regular mappings this is the
    /// host page size (typically 4 KiB); for hugetlb mappings it is the huge page size (2 MiB).
    /// This is because `mmap`/`munmap` operate at page granularity — the kernel cannot map or
    /// protect a partial page. For example, requesting 5000 bytes on a 4 KiB-page host yields
    /// an `mmap_size` of 8192 bytes (2 pages).
    ///
    /// The invariant is: `mmap_size == align_up!(requested_size, page_size)`.
    fn allocate_protected(
        requested_size: usize,
        hugetlb_flags: libc::c_int,
    ) -> Result<Self, MemoryError> {
        // Strategy: over-allocate by up to `GUEST_MEMORY_ALIGNMENT - page_size`, then trim
        // the unaligned head and tail via munmap, leaving a 2 MiB-aligned region of
        // `size_page_multiple` bytes.
        //
        //         ptr                          ptr + alloc_size
        //          |                                  |
        //          v                                  v
        //          +------+------------------+--------+
        //          | head |   guest memory   |  tail  |
        //          +------+------------------+--------+
        //                 ^                  ^
        //                 |                  |
        //           aligned_ptr       aligned_ptr + size_page_multiple
        //          (2 MiB-aligned)
        //
        //  1. Round requested_size up to page size -> `size_page_multiple`.
        //  2. mmap(`size_page_multiple + GUEST_MEMORY_ALIGNMENT - page_size`) -> `ptr`. `ptr` is
        //     page-aligned, so the worst-case distance to the next 2 MiB boundary is
        //     `GUEST_MEMORY_ALIGNMENT - page_size` bytes. This guarantees the allocation contains
        //     at least one 2 MiB-aligned region of `size_page_multiple` bytes.
        //  3. Compute `aligned_ptr` = first 2 MiB boundary ≥ `ptr`.
        //  4. munmap the head (`ptr..aligned_ptr`) and tail (`aligned_ptr +
        //     size_page_multiple..end`).
        //  5. Return the 2 MiB-aligned region of `size_page_multiple` bytes.
        //
        // Note: when `hugetlb_flags` is set, `page_size` equals `GUEST_MEMORY_ALIGNMENT` (2 MiB),
        // so `alloc_size == size_page_multiple` (no over-allocation). This is correct because the
        // kernel guarantees hugetlb mappings are already aligned to the huge page size.
        if requested_size == 0 {
            return Err(MemoryError::ZeroSize);
        }
        let page_size = Self::page_size(hugetlb_flags);
        let size_page_multiple = align_up!(requested_size, page_size);

        // Over-allocate to guarantee we can find a 2 MiB-aligned sub-region of the desired size.
        // The over-allocation is `GUEST_MEMORY_ALIGNMENT - page_size` because the mmap return
        // address is page-aligned, so we need at most that many extra bytes to reach the next
        // 2 MiB boundary. For hugetlb (page_size == 2 MiB), this is zero — no over-allocation
        // needed since the kernel already returns 2 MiB-aligned addresses.
        let alloc_size = size_page_multiple + GUEST_MEMORY_ALIGNMENT - page_size;

        // SAFETY: anonymous private mapping with no fd; does not alias existing memory.
        // The returned region is PROT_NONE (inaccessible) until the caller re-maps it.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                alloc_size,
                libc::PROT_NONE,
                hugetlb_flags | libc::MAP_PRIVATE | libc::MAP_NORESERVE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(MemoryError::MmapRegionError(MmapRegionError::Mmap(
                std::io::Error::last_os_error(),
            )));
        }

        // Find the first 2 MiB-aligned address within the allocation.
        let aligned_ptr = align_up!(ptr as usize, GUEST_MEMORY_ALIGNMENT);

        // Compute head/tail sizes to trim. Both are guaranteed to be page-aligned because
        // `ptr` is page-aligned (from mmap), `aligned_ptr` is 2 MiB-aligned (a multiple of
        // page size), and `size_page_multiple` is a page multiple by construction.
        let head_size = aligned_ptr - ptr as usize;
        let tail_size = alloc_size - head_size - size_page_multiple;

        // Sanity checks: the three parts must exactly partition the allocation.
        assert_eq!(
            head_size + size_page_multiple + tail_size,
            alloc_size,
            "Allocated memory is not fully partitioned"
        );
        assert_eq!(
            ptr as usize + head_size,
            aligned_ptr,
            "Head and aligned portion aren't adjacent"
        );
        assert_eq!(
            aligned_ptr + size_page_multiple,
            ptr as usize + alloc_size - tail_size,
            "Tail and aligned portion aren't adjacent"
        );
        assert_eq!(
            head_size % page_size,
            0,
            "head size is not a multiple of page-size"
        );
        assert_eq!(
            tail_size % page_size,
            0,
            "tail size is not a multiple of page-size"
        );

        // Unmap the head and tail to release them back to the kernel.
        // Failures are non-critical (at worst we leak a `PROT_NONE` VMA slot), so we only print a
        // warning.
        if head_size > 0 {
            // SAFETY: `ptr` is page-aligned and `head_size` is a page multiple within our mapping.
            let ret = unsafe { libc::munmap(ptr, head_size) };
            if ret != 0 {
                warn_unrestricted!("munmap failed: {}", std::io::Error::last_os_error(),);
            }
        }
        if tail_size > 0 {
            // SAFETY: address is page-aligned and `tail_size` is a page multiple within our
            // mapping.
            let ret = unsafe {
                libc::munmap((aligned_ptr + size_page_multiple) as *mut c_void, tail_size)
            };
            if ret != 0 {
                warn_unrestricted!("munmap failed: {}", std::io::Error::last_os_error(),);
            }
        }

        Ok(Self {
            mmap_address: aligned_ptr as *mut u8,
            mmap_size: size_page_multiple,
        })
    }

    /// Allocates a region of memory of the given size, aligned with [GUEST_MEMORY_ALIGNMENT].
    ///
    /// Note: the returned region of memory might be bigger than the requested size, as it is
    /// aligned to page-size.
    fn allocate(
        size: usize,
        prot: libc::c_int,
        flags: libc::c_int,
        fd: libc::c_int,
        offset: libc::off_t,
    ) -> Result<Self, MemoryError> {
        let hugetlb_flags = Self::extract_huge_tlb_mmap_flags(flags);

        // This function works by doing a mmap fixed over a GuestMmapRegion allocated with
        // PROT_NONE.
        let ret = Self::allocate_protected(size, hugetlb_flags)?;

        // SAFETY: this mmap is performed over the same memory region we just allocated, so it's
        // guarantee it's not in use elsewhere.
        let addr = unsafe {
            libc::mmap(
                ret.mmap_address.cast::<c_void>(),
                ret.mmap_size,
                prot,
                flags | libc::MAP_FIXED,
                fd,
                offset,
            )
        };
        if addr == libc::MAP_FAILED {
            return Err(MemoryError::MmapRegionError(MmapRegionError::Mmap(
                std::io::Error::last_os_error(),
            )));
        }
        assert_eq!(
            addr.cast::<u8>(),
            ret.mmap_address,
            "mmap fixed returned a different address"
        );

        Ok(ret)
    }

    /// Given some mmap flags, extracts the ones related to hugetlb
    fn extract_huge_tlb_mmap_flags(flags: libc::c_int) -> libc::c_int {
        flags & HUGETLB_FLAG_MASK
    }

    fn page_size(flags: libc::c_int) -> usize {
        match Self::extract_huge_tlb_mmap_flags(flags) {
            0 => host_page_size(),
            flags if flags == libc::MAP_HUGETLB | libc::MAP_HUGE_2MB => mib_to_bytes(2),
            _ => unreachable!("Only 2MiB hugetlb pages are supported"),
        }
    }
}

impl Drop for RawGuestRegionMmap {
    fn drop(&mut self) {
        // SAFETY: All memory access is done via GuestRegionMmap, and at this point there are no
        // references to that.
        let ret = unsafe { libc::munmap(self.mmap_address.cast::<c_void>(), self.mmap_size) };
        // Panicking if unmapping failed: otherwise the guest memory might still be accessible after
        // drop!
        assert_eq!(
            ret,
            0,
            "munmap of guest region failed: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// SAFETY: Send and Sync aren't automatically inherited for the raw address pointer.
/// RawGuestRegionMmap exclusively owns the memory region and doesn't expose the raw pointer for
/// concurrent mutation.
unsafe impl Send for RawGuestRegionMmap {}
/// SAFETY: See comment above.
unsafe impl Sync for RawGuestRegionMmap {}

/// Read-only `MAP_PRIVATE` view of an immutable snapshot backing file, used by
/// [`GuestMemoryExtension::revert_dirty_pages`] to restore small file-backed dirty sets via
/// `memcpy` without kernel `MADV_DONTNEED` / KVM `mmu_notifier` / EPT teardown overhead.
#[derive(Debug)]
struct ReadOnlyBackingView {
    ptr: *const u8,
    len: usize,
}

// SAFETY: `ReadOnlyBackingView` is an immutable `PROT_READ` mapping of a snapshot backing file
// that is never mutated and only unmapped in `Drop`.
unsafe impl Send for ReadOnlyBackingView {}
// SAFETY: Shared concurrent reads of a `PROT_READ` mapping are sound.
unsafe impl Sync for ReadOnlyBackingView {}

impl Drop for ReadOnlyBackingView {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` and `self.len` come from a successful `libc::mmap`.
        unsafe {
            libc::munmap(self.ptr.cast_mut().cast(), self.len);
        }
    }
}

/// A region of guest memory. Unmapped on drop.
/// Note: this implements automatic defer for vm_memory::GuestRegionMmap, so it can be used in its
/// place.
#[derive(Debug)]
pub struct GuestRegionMmap {
    /// Held for its `Drop` impl which unmaps the guest memory region.
    _region: RawGuestRegionMmap,
    proxy: vm_memory::GuestRegionMmap<Option<AtomicBitmap>>,
    /// Per-2 MiB chunk mask indicating sparse all-zero snapshot holes overmapped with
    /// `MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE` + `MADV_HUGEPAGE` so guest writes in
    /// untouched zero RAM allocate 2 MiB THPs and discard in O(chunks) via `MADV_DONTNEED`.
    pub(crate) anon_thp_chunks: Vec<bool>,
    /// Optional read-only `MAP_PRIVATE` view of the snapshot backing file for fast in-place
    /// `memcpy` rollback of small file-backed dirty sets (keeps hot EPT entries warm and avoids
    /// per-extent `MADV_DONTNEED` + KVM `mmu_notifier` TLB shootdowns).
    ro_backing_view: Option<ReadOnlyBackingView>,
    /// Per-host-page bitmap of 4 KiB pages strictly inside `SEEK_HOLE` intervals of the snapshot
    /// backing file (guaranteed `0x00` in `C0`), enabling zero-read `memset(0)` restores instead
    /// of faulting `ro_backing_view`.
    file_zero_pages: Vec<u64>,
}

impl Deref for GuestRegionMmap {
    type Target = vm_memory::GuestRegionMmap<Option<AtomicBitmap>>;

    fn deref(&self) -> &Self::Target {
        &self.proxy
    }
}

impl GuestRegionMmap {
    /// Creates a new [GuestRegionMmap], by actually allocating the guest memory with the given
    /// properties.
    pub(crate) fn allocate(
        guest_base: GuestAddress,
        size: usize,
        prot: libc::c_int,
        flags: libc::c_int,
        file_offset: Option<FileOffset>,
        track_dirty_pages: bool,
    ) -> Result<Self, MemoryError> {
        let (fd, offset) = if let Some(ref f_off) = file_offset {
            let fd = f_off.file().as_raw_fd();
            let offset = f_off
                .start()
                .try_into()
                .map_err(|_| MemoryError::OffsetTooLarge)?;
            (fd, offset)
        } else {
            (-1, 0)
        };
        let region = RawGuestRegionMmap::allocate(size, prot, flags, fd, offset)?;

        let mut builder = MmapRegionBuilder::new_with_bitmap(
            size,
            track_dirty_pages.then(|| AtomicBitmap::with_len(size)),
        )
        .with_mmap_prot(prot)
        .with_mmap_flags(flags);

        if let Some(file_offset) = file_offset {
            builder = builder.with_file_offset(file_offset);
        }

        // SAFETY: the memory mapping is valid, and has the same flags passed to builder.
        unsafe {
            builder = builder.with_raw_mmap_pointer(region.mmap_address);
        }

        let mmap_region = builder.build().map_err(MemoryError::MmapRegionError)?;
        // The memory cannot be double-owned: OwnedRegionMmap should be responsible for deallocation
        assert!(!mmap_region.owned());
        // `region` and `mapping` need to point to the same address.
        assert_eq!(region.mmap_address, mmap_region.as_ptr());
        // Size might differ, as region.mmap_size is page-aligned. But it for sure cannot be
        // smaller.
        assert!(region.mmap_size >= mmap_region.size());

        Ok(GuestRegionMmap {
            _region: region,
            proxy: vm_memory::GuestRegionMmap::new(mmap_region, guest_base)
                .ok_or(MemoryError::VmMemoryError)?,
            anon_thp_chunks: Vec::new(),
            ro_backing_view: None,
            file_zero_pages: Vec::new(),
        })
    }

    /// Best-effort creation of a read-only `MAP_PRIVATE` view of the snapshot backing file so
    /// small file-backed dirty sets can be reverted via `memcpy` instead of `MADV_DONTNEED`.
    pub(crate) fn attach_ro_backing_view(&mut self) {
        let Some(f_off) = self.file_offset() else {
            return;
        };
        let len = self.size();
        if len == 0 {
            return;
        }
        let Ok(offset) = libc::off_t::try_from(f_off.start()) else {
            return;
        };
        let fd = f_off.file().as_raw_fd();
        // SAFETY: `fd` is a valid open snapshot backing file descriptor with at least
        // `offset + len` bytes; mapping is strictly `PROT_READ | MAP_PRIVATE` and unmapped on drop.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                fd,
                offset,
            )
        };
        if ptr != libc::MAP_FAILED {
            // Disable sequential fault-around / readahead on scattered 4 KiB rollback reads.
            // SAFETY: `ptr`..`ptr + len` is a valid mapping just created by `mmap`.
            unsafe {
                let _ = libc::madvise(ptr, len, libc::MADV_RANDOM);
            }
            self.ro_backing_view = Some(ReadOnlyBackingView {
                ptr: ptr.cast::<u8>(),
                len,
            });
        }
    }

    /// Overmaps 2 MiB-aligned sparse holes of a `MAP_PRIVATE` file-backed snapshot region
    /// with anonymous `MADV_HUGEPAGE` mappings.
    ///
    /// Every byte inside a `SEEK_HOLE`..`SEEK_DATA` interval of the snapshot backing file is
    /// guaranteed to read as `0x00`. Replacing 2 MiB-aligned hole chunks with
    /// `MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE` + `MADV_HUGEPAGE` preserves exact C0
    /// contents (zero bytes) and shared page-cache `PSS` for all non-zero snapshot chunks,
    /// while letting guest allocations in untouched zero RAM back onto 2 MiB THPs so
    /// `MADV_DONTNEED` rollback discards tens of MiB in microseconds instead of walking
    /// thousands of 4 KiB pages.
    pub(crate) fn overlay_sparse_holes_with_anon_thp(&mut self) {
        let thp_chunk = GUEST_MEMORY_ALIGNMENT;
        let region_size = self.size();
        let base_ptr = self.as_ptr();
        if region_size < thp_chunk || !(base_ptr as usize).is_multiple_of(thp_chunk) {
            return;
        }
        let Some(f_off) = self.file_offset() else {
            return;
        };
        let fd = f_off.file().as_raw_fd();
        let file_start = f_off.start();
        let Some(region_end) = file_start.checked_add(region_size as u64) else {
            return;
        };

        let page_size = host_page_size();
        let total_pages = region_size / page_size;
        let mut zero_pages = vec![0u64; total_pages.div_ceil(64)];
        let mut has_zero_pages = false;
        let mut hole_ranges: Vec<(usize, usize)> = Vec::new();
        let mut cursor = file_start;
        while cursor < region_end {
            // SAFETY: `fd` is an open regular snapshot file descriptor.
            let hole_start = unsafe { libc::lseek(fd, cursor.cast_signed(), libc::SEEK_HOLE) };
            if hole_start < 0 {
                break;
            }
            let hole_start = hole_start.cast_unsigned().min(region_end);
            if hole_start >= region_end {
                break;
            }
            // SAFETY: `fd` is an open regular snapshot file descriptor.
            let next_data = unsafe { libc::lseek(fd, hole_start.cast_signed(), libc::SEEK_DATA) };
            let hole_end = if next_data < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENXIO) {
                    region_end
                } else {
                    break;
                }
            } else {
                next_data.cast_unsigned().min(region_end)
            };

            if hole_end > hole_start {
                let rel_start = u64_to_usize(hole_start - file_start);
                let rel_end = u64_to_usize(hole_end - file_start);
                // Record exact host-page-aligned holes strictly inside `[rel_start, rel_end)`.
                let page_start = align_up!(rel_start, page_size) / page_size;
                let page_end = align_down!(rel_end, page_size) / page_size;
                if page_end > page_start {
                    has_zero_pages = true;
                    let mut p = page_start;
                    while p < page_end {
                        let word = p / 64;
                        let bit = p % 64;
                        if bit == 0 && page_end - p >= 64 {
                            zero_pages[word] = u64::MAX;
                            p += 64;
                        } else {
                            let take = (64 - bit).min(page_end - p);
                            let mask = if take == 64 {
                                u64::MAX
                            } else {
                                ((1u64 << take) - 1) << bit
                            };
                            zero_pages[word] |= mask;
                            p += take;
                        }
                    }
                }
                let aligned_start = align_up!(rel_start, thp_chunk);
                let aligned_end = align_down!(rel_end, thp_chunk);
                if aligned_end > aligned_start {
                    hole_ranges.push((aligned_start, aligned_end - aligned_start));
                }
            }
            if hole_end <= cursor {
                break;
            }
            cursor = hole_end;
        }
        // Restore file offset to 0 as hygiene.
        // SAFETY: `fd` is valid.
        unsafe {
            let _ = libc::lseek(fd, 0, libc::SEEK_SET);
        }

        if has_zero_pages {
            self.file_zero_pages = zero_pages;
        }

        if hole_ranges.is_empty() {
            return;
        }

        let num_chunks = region_size / thp_chunk;
        let mut mask = vec![false; num_chunks];
        let mut overlaid_any = false;
        for (off, len) in hole_ranges {
            // SAFETY: `[base_ptr + off, base_ptr + off + len)` is a 2 MiB-aligned subrange
            // strictly inside our owned `RawGuestRegionMmap` mapping, and no vCPUs exist yet.
            let mapped = unsafe {
                libc::mmap(
                    base_ptr.add(off).cast(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_FIXED | libc::MAP_ANONYMOUS | libc::MAP_PRIVATE | libc::MAP_NORESERVE,
                    -1,
                    0,
                )
            };
            if mapped == libc::MAP_FAILED {
                continue;
            }
            // Best-effort THP hint; ignore error if kernel THP is disabled.
            // SAFETY: `mapped`..`mapped + len` is our valid anonymous VMA.
            unsafe {
                let _ = libc::madvise(mapped, len, libc::MADV_HUGEPAGE);
            }
            let first_chunk = off / thp_chunk;
            let chunk_cnt = len / thp_chunk;
            for item in &mut mask[first_chunk..first_chunk + chunk_cnt] {
                *item = true;
            }
            overlaid_any = true;
        }

        if overlaid_any {
            self.anon_thp_chunks = mask;
        }
    }
}

/// A contiguous 2 MiB-aligned KVM memslot slice within a single-slot snapshot `Dram` region.
///
/// Sparse-zero 2 MiB hole runs (`is_anon_thp == true`) are registered WITHOUT
/// `KVM_MEM_LOG_DIRTY_PAGES` so KVM backs them with 2 MiB EPT huge pages; non-zero snapshot runs
/// (`is_anon_thp == false`) retain exact 4 KiB KVM dirty tracking.
#[derive(Debug, Clone, Copy)]
pub(crate) struct KvmSubslot {
    pub(crate) slot: u32,
    pub(crate) byte_offset: usize,
    pub(crate) byte_len: usize,
    pub(crate) is_anon_thp: bool,
}

/// An extension to GuestMemoryRegion that can be split into multiple KVM slots of
/// the same slot_size, and stores the type of region, and the starting KVM slot number.
#[derive(Debug)]
pub struct GuestRegionMmapExt {
    /// the wrapped GuestRegionMmap
    pub inner: GuestRegionMmap,
    /// the type of region
    pub region_type: GuestRegionType,
    /// the starting KVM slot number assigned to this region
    pub slot_from: u32,
    /// the size of the slots of this region. Hotpluggable slots are a multiple of 64 host pages
    /// (256 KiB with 4 KiB pages), so each starts on a word of the region's dirty bitmap.
    slot_size: usize,
    /// a bitvec indicating whether slot `i` is plugged into KVM (1) or not (0)
    pub plugged: Mutex<BitVec>,
    /// Optional split KVM memslots separating file-backed snapshot runs from 2 MiB anonymous THP
    /// hole runs so KVM maps THP hole runs using 2 MiB EPT huge pages.
    pub(crate) kvm_subslots: Vec<KvmSubslot>,
    /// Pre-allocated scratch buffer for `mincore()` scans over `anon_thp` subslots during rollback
    /// so hot rollbacks avoid per-call 46 KiB heap allocations and zero-fills.
    pub(crate) mincore_scratch: Mutex<Vec<u8>>,
}

/// A guest memory slot, which is a slice of a guest memory region
#[derive(Debug)]
pub struct GuestMemorySlot<'a> {
    /// KVM memory slot number
    pub(crate) slot: u32,
    /// Start guest address of the slot
    pub(crate) guest_addr: GuestAddress,
    /// Corresponding slice in host memory
    pub(crate) slice: VolatileSlice<'a, BS<'a, Option<AtomicBitmap>>>,
}

impl From<&GuestMemorySlot<'_>> for kvm_userspace_memory_region {
    fn from(mem_slot: &GuestMemorySlot) -> Self {
        let flags = if mem_slot.slice.bitmap().is_some() {
            KVM_MEM_LOG_DIRTY_PAGES
        } else {
            0
        };
        kvm_userspace_memory_region {
            flags,
            slot: mem_slot.slot,
            guest_phys_addr: mem_slot.guest_addr.raw_value(),
            memory_size: mem_slot.slice.len() as u64,
            userspace_addr: mem_slot.slice.ptr_guard().as_ptr() as u64,
        }
    }
}

impl<'a> GuestMemorySlot<'a> {
    /// Dumps the dirty pages in this slot onto the writer
    // Inlined into a large caller, this per-page loop runs out of registers and slows down.
    #[inline(never)]
    pub(crate) fn dump_dirty<T: WriteVolatile + std::io::Seek>(
        &self,
        writer: &mut T,
        dirty_bitmap: &[u64],
        page_size: usize,
    ) -> Result<(), MemoryError> {
        let mut write_size = 0;
        let mut skip_size = 0;
        let mut dirty_batch_start = 0;

        assert_eq!(
            dirty_bitmap.len(),
            (self.slice.len() / page_size).div_ceil(64)
        );

        for (i, v) in dirty_bitmap.iter().enumerate() {
            for j in 0..64 {
                let is_page_dirty = ((v >> j) & 1u64) != 0u64;
                let page_offset = ((i * 64) + j) * page_size;

                // We process 64 pages at a time, however the number of pages
                // in the slot might not be a multiple of 64. We need to break
                // once we go past the last page that is actually part of the
                // region.
                if page_offset >= self.slice.len() {
                    break;
                }

                if is_page_dirty {
                    // We are at the start of a new batch of dirty pages.
                    if skip_size > 0 {
                        // Seek forward over the unmodified pages.
                        let offset = skip_size
                            .try_into()
                            .map_err(|_| MemoryError::SlotSizeTooLarge)?;
                        writer
                            .seek(SeekFrom::Current(offset))
                            .map_err(MemoryError::SeekError)?;
                        dirty_batch_start = page_offset;
                        skip_size = 0;
                    }
                    write_size += page_size;
                } else {
                    // We are at the end of a batch of dirty pages.
                    if write_size > 0 {
                        // Dump the dirty pages.
                        let slice = &self.slice.subslice(dirty_batch_start, write_size)?;
                        writer.write_all_volatile(slice)?;
                        write_size = 0;
                    }
                    skip_size += page_size;
                }
            }
        }

        if write_size > 0 {
            writer.write_all_volatile(&self.slice.subslice(dirty_batch_start, write_size)?)?;
        }

        // Advance the cursor even if the trailing pages are clean, so that the
        // next slot starts writing at the correct offset.
        if skip_size > 0 {
            writer
                .seek(SeekFrom::Current(skip_size.try_into().unwrap()))
                .map_err(MemoryError::SeekError)?;
        }

        Ok(())
    }

    /// Makes the slot host memory PROT_NONE (true) or PROT_READ|PROT_WRITE (false)
    pub(crate) fn protect(&self, protected: bool) -> Result<(), MemoryError> {
        let prot = if protected {
            libc::PROT_NONE
        } else {
            libc::PROT_READ | libc::PROT_WRITE
        };
        // SAFETY: Parameters refer to an existing host memory region
        let ret = unsafe {
            libc::mprotect(
                self.slice.ptr_guard_mut().as_ptr().cast(),
                self.slice.len(),
                prot,
            )
        };
        if ret != 0 {
            Err(MemoryError::Mprotect(std::io::Error::last_os_error()))
        } else {
            Ok(())
        }
    }
}

impl GuestRegionMmapExt {
    /// Whether the mapping is `MAP_SHARED`, so another mapping of the same
    /// file sees the same pages.
    pub fn is_shared(&self) -> bool {
        self.inner.flags() & libc::MAP_SHARED != 0
    }

    /// Whether this region is a `MAP_PRIVATE` file-backed mapping, so `MADV_DONTNEED`
    /// discards private copy-on-write pages and reverts reads to the immutable backing file.
    pub fn is_file_backed_private(&self) -> bool {
        self.inner.file_offset().is_some()
            && (self.inner.flags() & libc::MAP_PRIVATE != 0)
            && (self.inner.flags() & libc::MAP_ANONYMOUS == 0)
    }

    /// Adds a DRAM region which only contains a single plugged slot
    pub(crate) fn dram_from_mmap_region(region: GuestRegionMmap, slot: u32) -> Self {
        let slot_size = u64_to_usize(region.len());
        GuestRegionMmapExt {
            inner: region,
            region_type: GuestRegionType::Dram,
            slot_from: slot,
            slot_size,
            plugged: Mutex::new(BitVec::repeat(true, 1)),
            kvm_subslots: Vec::new(),
            mincore_scratch: Mutex::new(Vec::new()),
        }
    }

    /// Adds an hotpluggable region which can contain multiple slots and is initially unplugged
    pub(crate) fn hotpluggable_from_mmap_region(
        region: GuestRegionMmap,
        slot_from: u32,
        slot_size: usize,
    ) -> Self {
        let slot_cnt = (u64_to_usize(region.len())) / slot_size;
        assert!(
            slot_size.is_multiple_of(64 * host_page_size()),
            "hotpluggable slot size {slot_size} is not a multiple of 64 host pages"
        );

        GuestRegionMmapExt {
            inner: region,
            region_type: GuestRegionType::Hotpluggable,
            slot_from,
            slot_size,
            plugged: Mutex::new(BitVec::repeat(false, slot_cnt)),
            kvm_subslots: Vec::new(),
            mincore_scratch: Mutex::new(Vec::new()),
        }
    }

    /// Computes maximal contiguous 2 MiB-aligned `(byte_offset, byte_len, is_anon_thp)` runs for
    /// a restored `GuestRegionMmap` that has anonymous THP hole overlays. Returns empty when the
    /// region has no THP overlays or cannot be evenly divided into 2 MiB chunks.
    pub(crate) fn compute_thp_subslot_layout(
        region: &GuestRegionMmap,
    ) -> Vec<(usize, usize, bool)> {
        let mask = &region.anon_thp_chunks;
        if mask.is_empty() {
            return Vec::new();
        }
        let region_len = u64_to_usize(region.len());
        let thp_chunk = GUEST_MEMORY_ALIGNMENT;
        if mask.len() * thp_chunk != region_len {
            return Vec::new();
        }
        let mut runs = Vec::new();
        let mut i = 0;
        while i < mask.len() {
            let is_thp = mask[i];
            let start = i;
            while i < mask.len() && mask[i] == is_thp {
                i += 1;
            }
            runs.push((start * thp_chunk, (i - start) * thp_chunk, is_thp));
        }
        runs
    }

    #[cfg(test)]
    pub(crate) fn from_state(
        region: GuestRegionMmap,
        state: &GuestMemoryRegionState,
        slot_from: u32,
    ) -> Result<Self, MemoryError> {
        Self::from_state_with_subslots(region, state, slot_from, &[])
    }

    pub(crate) fn from_state_with_subslots(
        region: GuestRegionMmap,
        state: &GuestMemoryRegionState,
        slot_from: u32,
        subslot_layout: &[(usize, usize, bool)],
    ) -> Result<Self, MemoryError> {
        let slot_cnt = state.plugged.len();
        let region_len = u64_to_usize(region.len());
        let slot_size = region_len
            .checked_div(slot_cnt)
            .ok_or(MemoryError::ZeroSlots)?;
        if slot_size * slot_cnt != region_len {
            return Err(MemoryError::Unaligned {
                region_size: region.len(),
                slot_count: slot_cnt,
            });
        }

        let kvm_subslots: Vec<KvmSubslot> = subslot_layout
            .iter()
            .enumerate()
            .map(|(i, &(byte_offset, byte_len, is_anon_thp))| KvmSubslot {
                slot: slot_from + u32::try_from(i).expect("subslot count fits in u32"),
                byte_offset,
                byte_len,
                is_anon_thp,
            })
            .collect();

        let max_thp_pages = kvm_subslots
            .iter()
            .filter(|s| s.is_anon_thp)
            .map(|s| s.byte_len / host_page_size())
            .max()
            .unwrap_or(0);

        Ok(GuestRegionMmapExt {
            inner: region,
            slot_size,
            region_type: state.region_type,
            slot_from,
            plugged: Mutex::new(BitVec::from_iter(state.plugged.iter())),
            kvm_subslots,
            mincore_scratch: Mutex::new(vec![0u8; max_thp_pages]),
        })
    }

    /// Check whether the given guest address range falls within plugged slots.
    pub(crate) fn check_range_plugged(
        &self,
        caddr: MemoryRegionAddress,
        len: usize,
    ) -> Result<(), GuestMemoryError> {
        // caddr is guaranteed to be within the region by the caller
        // (try_for_each_region_in_range and discard_range validate this).
        let from = self
            .start_addr()
            .checked_add(caddr.raw_value())
            .expect("caddr should be within the region");
        if self
            .slots_intersecting_range(from, len)
            .any(|(_, plugged)| !plugged)
        {
            return Err(GuestMemoryError::HostAddressNotAvailable);
        }
        Ok(())
    }

    pub(crate) fn slot_cnt(&self) -> u32 {
        u32::try_from(u64_to_usize(self.len()) / self.slot_size).unwrap()
    }

    /// The words of slot `index` in a bitmap of the whole region, one bit per page.
    pub(crate) fn slot_words(&self, index: usize) -> Range<usize> {
        let pages = self.slot_size / host_page_size();
        assert_eq!(index * pages % 64, 0);
        let first = index * pages / 64;
        first..first + pages.div_ceil(64)
    }

    pub(crate) fn mem_slot(&self, slot: u32) -> GuestMemorySlot<'_> {
        assert!(slot >= self.slot_from && slot < self.slot_from + self.slot_cnt());

        let offset = ((slot - self.slot_from) as u64) * (self.slot_size as u64);

        GuestMemorySlot {
            slot,
            guest_addr: self.start_addr().unchecked_add(offset),
            slice: self
                .inner
                .get_slice(MemoryRegionAddress(offset), self.slot_size)
                .expect("slot range should be valid"),
        }
    }

    /// Returns a snapshot of the slots and their state at the time of calling
    ///
    /// Note: to avoid TOCTOU races use only within VMM thread.
    pub(crate) fn slots(&self) -> impl Iterator<Item = (GuestMemorySlot<'_>, bool)> {
        self.plugged
            .lock()
            .unwrap()
            .iter()
            .enumerate()
            .map(|(i, b)| {
                (
                    self.mem_slot(self.slot_from + u32::try_from(i).unwrap()),
                    *b,
                )
            })
            .collect::<Vec<_>>()
            .into_iter()
    }

    /// Returns a snapshot of the plugged slots at the time of calling
    ///
    /// Note: to avoid TOCTOU races use only within VMM thread.
    pub(crate) fn plugged_slots(&self) -> impl Iterator<Item = GuestMemorySlot<'_>> {
        self.slots()
            .filter(|(_, plugged)| *plugged)
            .map(|(slot, _)| slot)
    }

    pub(crate) fn slots_intersecting_range(
        &self,
        from: GuestAddress,
        len: usize,
    ) -> impl Iterator<Item = (GuestMemorySlot<'_>, bool)> {
        self.slots().filter(move |(slot, _)| {
            // Two intervals [a, b) and [c, d) intersect iff a < d && c < b.
            // This correctly handles the containment case where the slot fully
            // contains the range (or vice versa).
            let slot_start = slot.guest_addr;
            let Some(slot_end) = slot_start.checked_add(slot.slice.len() as u64) else {
                return false;
            };
            let Some(range_end) = from.checked_add(len as u64) else {
                return false;
            };
            slot_start < range_end && from < slot_end
        })
    }

    /// (un)plug a slot from an Hotpluggable memory region
    pub(crate) fn update_slot(
        &self,
        vm: &KvmVm,
        mem_slot: &GuestMemorySlot<'_>,
        plug: bool,
    ) -> Result<(), VmError> {
        // This function can only be called on hotpluggable regions!
        assert!(self.region_type == GuestRegionType::Hotpluggable);

        let mut bitmap_guard = self.plugged.lock().unwrap();
        let idx = (mem_slot.slot - self.slot_from) as usize;
        if bitmap_guard[idx] == plug {
            return Ok(());
        }

        // Commit the bitmap only once the protection and the KVM slot have both changed, rolling
        // back the first step if the second fails. A failed rollback has no way back, so it panics.
        let kvm_region = kvm_userspace_memory_region::from(mem_slot);
        if plug {
            // make it accessible _before_ adding it to KVM
            mem_slot.protect(false)?;
            if let Err(err) = vm.set_user_memory_region(kvm_region) {
                mem_slot
                    .protect(true)
                    .expect("cannot roll back the virtio-mem slot protection");
                return Err(err);
            }
            bitmap_guard.set(idx, true);
        } else {
            // to remove it we need to pass a size of zero
            let mut removed_region = kvm_region;
            removed_region.memory_size = 0;
            vm.set_user_memory_region(removed_region)?;
            // make it protected _after_ removing it from KVM
            if let Err(err) = mem_slot.protect(true) {
                vm.set_user_memory_region(kvm_region)
                    .expect("cannot roll back the virtio-mem slot in KVM");
                return Err(err.into());
            }
            bitmap_guard.set(idx, false);
        }
        Ok(())
    }

    pub(crate) fn discard_range(
        &self,
        caddr: MemoryRegionAddress,
        len: usize,
    ) -> Result<(), GuestMemoryError> {
        // The address and length can come straight from a guest descriptor (balloon), so reject
        // ranges that are not host page aligned or that run past the end of the region.
        let page_size = host_page_size() as u64;
        let start = caddr.raw_value();
        let aligned = start.is_multiple_of(page_size) && (len as u64).is_multiple_of(page_size);
        let Some(end) = start
            .checked_add(len as u64)
            .filter(|&end| aligned && end <= self.len())
        else {
            return Err(GuestMemoryError::InvalidGuestAddress(
                self.start_addr().unchecked_add(start),
            ));
        };

        // Only whole backing pages can be freed. With hugetlbfs, the partial huge pages at either
        // end of the range are zeroed instead, which allocates them if they were not backed yet.
        // Linux guests inflate the traditional balloon at most 1 MiB at a time, so with
        // hugetlbfs, inflation frees nothing and can increase host memory use. Free page hinting
        // reports whole huge pages, and so does free page reporting by default.
        let backing_page_size = RawGuestRegionMmap::page_size(self.inner.flags()) as u64;
        let backing_aligned_start = align_up!(start, backing_page_size).min(end);
        let backing_aligned_end = align_down!(end, backing_page_size).max(backing_aligned_start);
        let backing_aligned_addr = MemoryRegionAddress(backing_aligned_start);
        let backing_aligned_len = u64_to_usize(backing_aligned_end - backing_aligned_start);
        match (self.inner.file_offset(), self.inner.flags()) {
            _ if backing_aligned_len == 0 => (),
            // If and only if we are resuming from a snapshot file, we have a file and it's mapped
            // private
            (Some(_), flags) if flags & libc::MAP_PRIVATE != 0 => {
                self.remap_anonymous_range(backing_aligned_addr, backing_aligned_len)?
            }
            // MADV_REMOVE frees the backing pages of a shared file mapping and, unlike fallocate,
            // sends UFFD_EVENT_REMOVE to a registered userfaultfd.
            (Some(_), _) => {
                self.madvise_range(backing_aligned_addr, backing_aligned_len, libc::MADV_REMOVE)?
            }
            (None, _) => self.madvise_range(
                backing_aligned_addr,
                backing_aligned_len,
                libc::MADV_DONTNEED,
            )?,
        }

        for (edge_start, edge_end) in [(start, backing_aligned_start), (backing_aligned_end, end)] {
            let edge_addr = MemoryRegionAddress(edge_start);
            let edge_len = u64_to_usize(edge_end - edge_start);
            // Unplugged slots are PROT_NONE, and snapshots store them as holes.
            if edge_len == 0 || self.check_range_plugged(edge_addr, edge_len).is_err() {
                continue;
            }
            let edge = self.get_slice(edge_addr, edge_len)?;
            // SAFETY: `get_slice` bounds `edge` within this region's mapping,
            // and plugged memory is writable.
            unsafe { std::ptr::write_bytes(edge.ptr_guard_mut().as_ptr(), 0, edge.len()) };
        }
        Ok(())
    }

    fn remap_anonymous_range(
        &self,
        caddr: MemoryRegionAddress,
        len: usize,
    ) -> Result<(), GuestMemoryError> {
        // Mmap a new anonymous region over the present one in order to create a hole
        // with zero pages.
        // This workaround is (only) needed after resuming from a snapshot file because the
        // guest memory is mmaped from file as private. In this case, MADV_DONTNEED on the
        // file only drops any anonymous pages in range, but subsequent accesses would read
        // whatever page is stored on the backing file. Mmapping anonymous pages ensures
        // it's zeroed.
        // Keep MAP_NORESERVE to match the flags the region was created with (see `create`).
        // Without it the replacement is subject to overcommit accounting and can fail with
        // ENOMEM, by which point MAP_FIXED has already unmapped the range.
        // TODO: this does not re-apply the region's madvise flags, so it would drop the
        // MADV_HUGEPAGE hint on a THP + file-restore VM. That combination is unsupported
        // today; revisit if it becomes supported.
        //
        // Map each intersecting slot directly to its final protection: fully unplugged
        // slots get PROT_NONE, plugged (or mixed) slots stay PROT_READ | PROT_WRITE. This
        // avoids mapping the whole range PROT_READ | PROT_WRITE and then reprotecting the
        // unplugged slots.
        let base = self.start_addr().raw_value();
        let from = base
            .checked_add(caddr.raw_value())
            .expect("caddr should be within the region");
        let to = from
            .checked_add(len as u64)
            .expect("range should be within the region");
        for (slot, plugged) in self.slots_intersecting_range(GuestAddress(from), len) {
            let slot_start = slot.guest_addr.raw_value();
            let slot_end = slot_start
                .checked_add(slot.slice.len() as u64)
                .expect("slot should be within the region");
            let start = slot_start.max(from);
            let end = slot_end.min(to);
            let host = self.get_host_address(MemoryRegionAddress(start - base))?;
            let prot = if plugged {
                libc::PROT_READ | libc::PROT_WRITE
            } else {
                libc::PROT_NONE
            };
            // SAFETY: [start, end) is clamped to this slot, so `host` and the length are
            // within the region's existing mapping. MAP_FIXED replaces exactly that range.
            let ret = unsafe {
                libc::mmap(
                    host.cast(),
                    u64_to_usize(end - start),
                    prot,
                    libc::MAP_FIXED | libc::MAP_ANONYMOUS | libc::MAP_PRIVATE | libc::MAP_NORESERVE,
                    -1,
                    0,
                )
            };
            // MAP_FIXED has already unmapped the old range, so a failure here cannot be
            // recovered from.
            if ret == libc::MAP_FAILED {
                panic!(
                    "discard_range: mmap failed: {:?}",
                    std::io::Error::last_os_error()
                );
            }
        }
        Ok(())
    }

    fn madvise_range(
        &self,
        caddr: MemoryRegionAddress,
        len: usize,
        advice: libc::c_int,
    ) -> Result<(), GuestMemoryError> {
        let host_addr = self.get_host_address(caddr)?;
        // SAFETY: `discard_range` checked that the range is aligned and lies within this region.
        let ret = unsafe { libc::madvise(host_addr.cast(), len, advice) };
        if ret < 0 {
            let os_error = std::io::Error::last_os_error();
            error!("discard_range: madvise failed: {:?}", os_error);
            return Err(GuestMemoryError::IOError(os_error));
        }
        Ok(())
    }
}

impl Deref for GuestRegionMmapExt {
    type Target = MmapRegion<Option<AtomicBitmap>>;

    fn deref(&self) -> &MmapRegion<Option<AtomicBitmap>> {
        &self.inner
    }
}

impl GuestMemoryRegionBytes for GuestRegionMmapExt {}

#[allow(clippy::cast_possible_wrap)]
#[allow(clippy::cast_possible_truncation)]
impl GuestMemoryRegion for GuestRegionMmapExt {
    type B = Option<AtomicBitmap>;

    fn len(&self) -> GuestUsize {
        self.inner.len()
    }

    fn start_addr(&self) -> GuestAddress {
        self.inner.start_addr()
    }

    fn bitmap(&self) -> BS<'_, Self::B> {
        self.inner.bitmap()
    }

    fn get_host_address(
        &self,
        addr: MemoryRegionAddress,
    ) -> vm_memory::guest_memory::Result<*mut u8> {
        self.inner.get_host_address(addr)
    }

    fn file_offset(&self) -> Option<&FileOffset> {
        self.inner.file_offset()
    }

    fn get_slice(
        &self,
        offset: MemoryRegionAddress,
        count: usize,
    ) -> vm_memory::guest_memory::Result<VolatileSlice<'_, BS<'_, Self::B>>> {
        self.inner.get_slice(offset, count)
    }
}

/// Creates a `Vec` of anonymous `GuestRegionMmap` with the given configuration.
pub fn memory_regions_from_ranges(
    regions: &[(GuestAddress, usize)],
    mmap_flags: libc::c_int,
    track_dirty_pages: bool,
    madvise_flags: libc::c_int,
) -> Result<Vec<GuestRegionMmap>, MemoryError> {
    regions
        .iter()
        .map(|&(start, size)| {
            memory_region_from_range(
                start,
                size,
                mmap_flags,
                None,
                track_dirty_pages,
                madvise_flags,
            )
        })
        .collect()
}

/// Creates a `Vec` of `GuestRegionMmap` mapped from a file: the first region at `file_offset`,
/// each following one right after the previous.
pub fn memory_regions_from_ranges_file_backed(
    regions: &[(GuestAddress, usize)],
    mmap_flags: libc::c_int,
    file_offset: FileOffset,
    track_dirty_pages: bool,
    madvise_flags: libc::c_int,
) -> Result<Vec<GuestRegionMmap>, MemoryError> {
    let end = regions
        .iter()
        .try_fold(file_offset.start(), |acc, &(_, size)| {
            acc.checked_add(size as u64)
        })
        .ok_or(MemoryError::OffsetTooLarge)?;
    // Use the end offset rather than `fstat`: a block device reports `st_size == 0`.
    let file_size = file_offset
        .file()
        .seek(SeekFrom::End(0))
        .map_err(MemoryError::SeekError)?;

    // Ensure we do not mmap beyond EOF. The kernel would allow that, but a SIGBUS is triggered
    // on an attempted access to a page of the mapping that lies beyond the end of the file.
    if end > file_size {
        return Err(MemoryError::OffsetTooLarge);
    }

    let mut offset = file_offset.start();
    regions
        .iter()
        .map(|&(start, size)| {
            let guest_memory = memory_region_from_range(
                start,
                size,
                mmap_flags,
                Some(FileOffset::from_arc(Arc::clone(file_offset.arc()), offset)),
                track_dirty_pages,
                madvise_flags,
            )?;
            offset += size as u64;
            Ok(guest_memory)
        })
        .collect()
}

/// Creates a single `GuestRegionMmap`, mapped from `file_offset` if given.
fn memory_region_from_range(
    start: GuestAddress,
    size: usize,
    mmap_flags: libc::c_int,
    file_offset: Option<FileOffset>,
    track_dirty_pages: bool,
    madvise_flags: libc::c_int,
) -> Result<GuestRegionMmap, MemoryError> {
    let guest_memory = GuestRegionMmap::allocate(
        start,
        size,
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_NORESERVE | mmap_flags,
        file_offset,
        track_dirty_pages,
    )?;
    // SAFETY: The referenced memory was just mapped.
    let ret = unsafe {
        libc::madvise(
            guest_memory.as_ptr().cast(),
            guest_memory.size(),
            madvise_flags,
        )
    };
    if ret != 0 {
        return Err(MemoryError::Madvise(io::Error::last_os_error()));
    }
    Ok(guest_memory)
}

/// Creates a GuestMemoryMmap from raw regions.
pub fn anonymous(
    regions: &[(GuestAddress, usize)],
    track_dirty_pages: bool,
    huge_pages: HugePageConfig,
) -> Result<Vec<GuestRegionMmap>, MemoryError> {
    memory_regions_from_ranges(
        regions,
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | huge_pages.mmap_flags(),
        track_dirty_pages,
        huge_pages.madvise_flags(),
    )
}

/// A single memfd backing all guest memory regions, laid out like a guest memory snapshot file.
///
/// Regions are allocated in order with [`MemfdBacking::allocate`]. The memfd is sized up front
/// and sealed, so the total size of all regions must be known when creating it.
#[derive(Debug)]
pub struct MemfdBacking {
    /// The memfd. In an [Arc], so it can be placed inside a [FileOffset].
    pub file: Arc<File>,
    /// Size of the part of the memfd that regions have been mapped from so far. The next region
    /// is mapped at this offset.
    allocated_size: u64,
    /// Guest address at which the last allocated region ends. The next region must start at or
    /// after it.
    next_guest_addr: GuestAddress,
}

impl MemfdBacking {
    /// Creates a sealed memfd of `total_size` bytes.
    pub fn new(total_size: u64, huge_pages: HugePageConfig) -> Result<Self, MemoryError> {
        let memfd_file = create_memfd(total_size, huge_pages.into())?.into_file();
        Ok(Self {
            file: Arc::new(memfd_file),
            allocated_size: 0,
            next_guest_addr: GuestAddress(0),
        })
    }

    /// Maps `regions` `MAP_SHARED` from the memfd, one after the other, right after the regions
    /// allocated so far. Fails if they do not fit in what is left of the memfd.
    ///
    /// # Panics
    ///
    /// If `regions` are not in increasing guest address order, or if any of them starts below the
    /// end of a previously allocated region.
    pub fn allocate(
        &mut self,
        regions: &[(GuestAddress, usize)],
        track_dirty_pages: bool,
        huge_pages: HugePageConfig,
    ) -> Result<Vec<GuestRegionMmap>, MemoryError> {
        let mut next_guest_addr = self.next_guest_addr;
        for &(start, size) in regions {
            assert!(
                start >= next_guest_addr,
                "memfd-backed region at {:#x} allocated after a region ending at {:#x}:regions \
                 should be allocated in increasing order.",
                start.0,
                next_guest_addr.0
            );
            next_guest_addr = start
                .checked_add(size as u64)
                .ok_or(MemoryError::OffsetTooLarge)?;
        }

        let guest_memory = memory_regions_from_ranges_file_backed(
            regions,
            libc::MAP_SHARED | huge_pages.mmap_flags(),
            FileOffset::from_arc(Arc::clone(&self.file), self.allocated_size),
            track_dirty_pages,
            huge_pages.madvise_flags(),
        )?;
        // `memory_regions_from_ranges_file_backed` checked that every region ends within the
        // memfd.
        self.allocated_size += guest_memory.iter().map(|r| r.len()).sum::<u64>();
        self.next_guest_addr = next_guest_addr;
        Ok(guest_memory)
    }
}

/// Creates a GuestMemoryMmap given a `file` containing the data
/// and a `state` containing mapping information.
pub fn snapshot_file(
    file: File,
    regions: &[(GuestAddress, usize)],
    track_dirty_pages: bool,
    huge_pages: HugePageConfig,
) -> Result<Vec<GuestRegionMmap>, MemoryError> {
    let mut mapped = memory_regions_from_ranges_file_backed(
        regions,
        libc::MAP_PRIVATE,
        FileOffset::new(file, 0),
        track_dirty_pages,
        huge_pages.madvise_flags(),
    )?;
    if huge_pages == HugePageConfig::None {
        for region in &mut mapped {
            region.overlay_sparse_holes_with_anon_thp();
            if track_dirty_pages {
                region.attach_ro_backing_view();
            }
        }
    }
    Ok(mapped)
}

/// Marks as dirty the `len` bytes of guest memory mapped at host address `ptr`.
///
/// `[ptr, ptr + len)` must lie within a single region of `mem`, as ranges resolved with
/// `get_slice` do.
///
/// # Panics
///
/// Panics if `len > 0` and the range does not fall within a single region.
pub fn mark_dirty_host(mem: &GuestMemoryMmap, ptr: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    let start = ptr as usize;
    let end = start.strict_add(len);
    for region in mem.iter() {
        let region_start = region.as_ptr() as usize;
        let region_end = region_start.strict_add(region.size());
        if region_start <= start && end <= region_end {
            region
                .bitmap()
                .mark_dirty(start.strict_sub(region_start), len);
            return;
        }
    }
    unreachable!("host range {ptr:p}+{len:#x} is not within a single guest memory region");
}

/// Marks dirty in `bitmap` the pages whose bits are set in `bits`.
fn set_bits(bitmap: &AtomicBitmap, bits: &[u64]) {
    for (i, &word) in bits.iter().enumerate() {
        let mut word = word;
        while word != 0 {
            bitmap.set_bit(i * 64 + word.trailing_zeros() as usize);
            word &= word - 1;
        }
    }
}

/// Defines the interface for snapshotting memory.
pub trait GuestMemoryExtension
where
    Self: Sized,
{
    /// Describes GuestMemoryMmap through a GuestMemoryState struct.
    fn describe(&self) -> GuestMemoryState;

    /// Mark memory range as dirty
    fn mark_dirty(&self, addr: GuestAddress, len: usize);

    /// Dumps all contents of GuestMemoryMmap to a writer.
    fn dump<T: WriteVolatile + std::io::Seek>(&self, writer: &mut T) -> Result<(), MemoryError>;

    /// Dumps all non-zero pages of GuestMemoryMmap to a newly truncated writer, skipping
    /// all-zero pages via `seek` to produce a sparse snapshot memory file.
    fn dump_sparse<T: WriteVolatile + std::io::Seek>(
        &self,
        writer: &mut T,
    ) -> Result<(), MemoryError>;

    /// Dumps all pages of GuestMemoryMmap present in `dirty_bitmap` to a writer.
    fn dump_dirty<T: WriteVolatile + std::io::Seek>(
        &self,
        writer: &mut T,
        dirty_bitmap: &DirtyBitmap,
    ) -> Result<(), MemoryError>;

    /// Takes Firecracker's dirty bits, one bitmap per region, clearing them. Every region must
    /// track dirty pages.
    #[must_use]
    fn take_dirty(&self) -> DirtyBitmap;

    /// Resets all the memory region bitmaps
    #[cfg(test)]
    fn reset_dirty(&self);

    /// ORs into `dirty_bitmap` each plugged slot's log, as `read_log` returns it. Stops at the
    /// first log that fails to read.
    fn merge_slot_kvm_dirty_logs<E, F>(
        &self,
        dirty_bitmap: &mut DirtyBitmap,
        read_log: F,
    ) -> Result<(), E>
    where
        F: FnMut(&GuestMemorySlot<'_>) -> Result<Vec<u64>, E>;

    /// Marks dirty again every page set in `dirty_bitmap`.
    fn store_dirty_bitmap(&self, dirty_bitmap: &DirtyBitmap);

    /// Apply a function to each region in a memory range
    fn try_for_each_region_in_range<F>(
        &self,
        addr: GuestAddress,
        range_len: usize,
        f: F,
    ) -> Result<(), GuestMemoryError>
    where
        F: FnMut(&GuestRegionMmapExt, MemoryRegionAddress, usize) -> Result<(), GuestMemoryError>;

    /// Discards a memory range, freeing the whole backing pages inside it and zeroing the rest
    fn discard_range(&self, addr: GuestAddress, range_len: usize) -> Result<(), GuestMemoryError>;

    /// Check whether the given guest address range falls entirely within plugged memory.
    /// Returns Err if the address is not in any region or is in an unplugged slot.
    fn check_range_plugged(&self, addr: GuestAddress, len: usize) -> Result<(), GuestMemoryError>;

    /// Whether every guest memory region is a `MAP_PRIVATE` file-backed mapping with
    /// dirty page tracking enabled, as required for in-place copy-on-write rollback.
    fn is_rollback_eligible(&self) -> bool;

    /// Discards private copy-on-write pages listed in `dirty_bitmap` via coalesced
    /// `MADV_DONTNEED` (falling back to a single whole-slot `MADV_DONTNEED` when a
    /// slot exceeds [`MADV_EXTENT_THRESHOLD`] extents), returning the total number of
    /// dirty host pages reverted to the immutable backing file.
    fn revert_dirty_pages(&self, dirty_bitmap: &DirtyBitmap) -> Result<u64, MemoryError>;
}

/// State of a guest memory region saved to file/buffer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestMemoryRegionState {
    // This should have been named `base_guest_addr` since it's _guest_ addr, but for
    // backward compatibility we have to keep this name. At least this comment should help.
    /// Base GuestAddress.
    pub base_address: u64,
    /// Region size.
    pub size: usize,
    /// Region type
    pub region_type: GuestRegionType,
    /// Plugged/unplugged status of each slot
    pub plugged: Vec<bool>,
}

/// Describes guest memory regions and their snapshot file mappings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestMemoryState {
    /// List of regions.
    pub regions: Vec<GuestMemoryRegionState>,
}

impl GuestMemoryState {
    /// Turns this [`GuestMemoryState`] into a description of guest memory regions as understood
    /// by the creation functions of [`GuestMemoryExtensions`]
    pub fn regions(&self) -> Vec<(GuestAddress, usize)> {
        self.regions
            .iter()
            .map(|region| (GuestAddress(region.base_address), region.size))
            .collect()
    }
}

impl GuestMemoryExtension for GuestMemoryMmap {
    /// Describes GuestMemoryMmap through a GuestMemoryState struct.
    fn describe(&self) -> GuestMemoryState {
        let mut guest_memory_state = GuestMemoryState::default();
        self.iter().for_each(|region| {
            guest_memory_state.regions.push(GuestMemoryRegionState {
                base_address: region.start_addr().0,
                size: u64_to_usize(region.len()),
                region_type: region.region_type,
                plugged: region.plugged.lock().unwrap().iter().by_vals().collect(),
            });
        });
        guest_memory_state
    }

    /// Mark memory range as dirty
    fn mark_dirty(&self, addr: GuestAddress, len: usize) {
        // ignore invalid ranges using .flatten()
        for slice in self.get_slices(addr, len).flatten() {
            slice.bitmap().mark_dirty(0, slice.len());
        }
    }

    /// Dumps all contents of GuestMemoryMmap to a writer.
    fn dump<T: WriteVolatile + std::io::Seek>(&self, writer: &mut T) -> Result<(), MemoryError> {
        self.iter()
            .flat_map(|region| region.slots())
            .try_for_each(|(mem_slot, plugged)| {
                if !plugged {
                    let ilen = i64::try_from(mem_slot.slice.len()).unwrap();
                    writer.seek(SeekFrom::Current(ilen)).unwrap();
                } else {
                    writer.write_all_volatile(&mem_slot.slice)?;
                }
                Ok(())
            })
            .map_err(MemoryError::WriteMemory)
    }

    /// Dumps all non-zero pages of GuestMemoryMmap to a newly created writer, seeking over
    /// all-zero pages so the resulting backing file preserves sparse holes.
    fn dump_sparse<T: WriteVolatile + std::io::Seek>(
        &self,
        writer: &mut T,
    ) -> Result<(), MemoryError> {
        let page_size = host_page_size();
        let mut page_buf = vec![0u8; page_size];

        for (mem_slot, plugged) in self.iter().flat_map(|region| region.slots()) {
            let slot_len = mem_slot.slice.len();
            if !plugged {
                let ilen = i64::try_from(slot_len).map_err(|_| MemoryError::SlotSizeTooLarge)?;
                writer
                    .seek(SeekFrom::Current(ilen))
                    .map_err(MemoryError::SeekError)?;
                continue;
            }

            let mut skip_size: usize = 0;
            let mut write_start: usize = 0;
            let mut write_size: usize = 0;
            let mut off: usize = 0;

            while off < slot_len {
                let step = page_size.min(slot_len - off);
                let sub = mem_slot
                    .slice
                    .subslice(off, step)
                    .map_err(|e| MemoryError::WriteMemory(GuestMemoryError::from(e)))?;
                sub.copy_to(&mut page_buf[..step]);
                let (chunks, rem) = page_buf[..step].as_chunks::<8>();
                let is_zero = chunks.iter().all(|w| *w == [0u8; 8]) && rem.iter().all(|&b| b == 0);

                if is_zero {
                    if write_size > 0 {
                        let slice = mem_slot
                            .slice
                            .subslice(write_start, write_size)
                            .map_err(|e| MemoryError::WriteMemory(GuestMemoryError::from(e)))?;
                        writer
                            .write_all_volatile(&slice)
                            .map_err(|e| MemoryError::WriteMemory(GuestMemoryError::from(e)))?;
                        write_size = 0;
                    }
                    skip_size += step;
                } else {
                    if skip_size > 0 {
                        let iskip =
                            i64::try_from(skip_size).map_err(|_| MemoryError::SlotSizeTooLarge)?;
                        writer
                            .seek(SeekFrom::Current(iskip))
                            .map_err(MemoryError::SeekError)?;
                        skip_size = 0;
                    }
                    if write_size == 0 {
                        write_start = off;
                    }
                    write_size += step;
                }
                off += step;
            }

            if write_size > 0 {
                let slice = mem_slot
                    .slice
                    .subslice(write_start, write_size)
                    .map_err(|e| MemoryError::WriteMemory(GuestMemoryError::from(e)))?;
                writer
                    .write_all_volatile(&slice)
                    .map_err(|e| MemoryError::WriteMemory(GuestMemoryError::from(e)))?;
            }
            if skip_size > 0 {
                let iskip = i64::try_from(skip_size).map_err(|_| MemoryError::SlotSizeTooLarge)?;
                writer
                    .seek(SeekFrom::Current(iskip))
                    .map_err(MemoryError::SeekError)?;
            }
        }
        Ok(())
    }

    /// Dumps all pages of GuestMemoryMmap present in `dirty_bitmap` to a writer.
    fn dump_dirty<T: WriteVolatile + std::io::Seek>(
        &self,
        writer: &mut T,
        dirty_bitmap: &DirtyBitmap,
    ) -> Result<(), MemoryError> {
        let page_size = host_page_size();

        assert_eq!(dirty_bitmap.len(), self.num_regions());
        for (region, region_bitmap) in self.iter().zip(dirty_bitmap) {
            assert_eq!(
                region_bitmap.len(),
                (region.size() / page_size).div_ceil(64)
            );
            for (j, (mem_slot, plugged)) in region.slots().enumerate() {
                if !plugged {
                    let ilen = i64::try_from(mem_slot.slice.len())
                        .map_err(|_| MemoryError::SlotSizeTooLarge)?;
                    writer
                        .seek(SeekFrom::Current(ilen))
                        .map_err(MemoryError::SeekError)?;
                } else {
                    let slot_bitmap = &region_bitmap[region.slot_words(j)];
                    mem_slot.dump_dirty(writer, slot_bitmap, page_size)?;
                }
            }
        }
        Ok(())
    }

    /// Takes Firecracker's dirty bits, one bitmap per region, clearing them. Every region must
    /// track dirty pages.
    fn take_dirty(&self) -> DirtyBitmap {
        self.iter()
            .map(|region| {
                (**region)
                    .bitmap()
                    .as_ref()
                    .expect("region should track dirty pages")
                    .get_and_reset()
            })
            .collect()
    }

    /// Resets all the memory region bitmaps
    #[cfg(test)]
    fn reset_dirty(&self) {
        self.iter().for_each(|region| {
            if let Some(bitmap) = (**region).bitmap() {
                bitmap.reset();
            }
        })
    }

    /// ORs into `dirty_bitmap` each plugged slot's log, as `read_log` returns it. Stops at the
    /// first log that fails to read.
    fn merge_slot_kvm_dirty_logs<E, F>(
        &self,
        dirty_bitmap: &mut DirtyBitmap,
        mut read_log: F,
    ) -> Result<(), E>
    where
        F: FnMut(&GuestMemorySlot<'_>) -> Result<Vec<u64>, E>,
    {
        for (region, region_bitmap) in self.iter().zip(dirty_bitmap.iter_mut()) {
            if !region.kvm_subslots.is_empty() {
                let page_size = host_page_size();
                let base_ptr = region.inner.as_ptr();
                let mut mincore_buf = region.mincore_scratch.lock().expect("Poisoned lock");
                for sub in &region.kvm_subslots {
                    let first_page = sub.byte_offset / page_size;
                    let num_pages = sub.byte_len / page_size;
                    let first_word = first_page / 64;
                    let num_words = num_pages.div_ceil(64);
                    let words = &mut region_bitmap[first_word..first_word + num_words];
                    if !sub.is_anon_thp {
                        let sub_slot = GuestMemorySlot {
                            slot: sub.slot,
                            guest_addr: region.start_addr().unchecked_add(sub.byte_offset as u64),
                            slice: region
                                .inner
                                .get_slice(
                                    MemoryRegionAddress(sub.byte_offset as u64),
                                    sub.byte_len,
                                )
                                .expect("subslot range should be valid"),
                        };
                        let log = read_log(&sub_slot)?;
                        assert_eq!(log.len(), words.len());
                        for (word, bits) in words.iter_mut().zip(log) {
                            *word |= bits;
                        }
                    } else {
                        if mincore_buf.len() < num_pages {
                            mincore_buf.resize(num_pages, 0);
                        }
                        // SAFETY: `[base_ptr + sub.byte_offset, +sub.byte_len)` is a valid
                        // page-aligned mapping owned by `region`, and `mincore_buf` has at least
                        // `num_pages` bytes.
                        let ret = unsafe {
                            libc::mincore(
                                base_ptr.add(sub.byte_offset).cast(),
                                sub.byte_len,
                                mincore_buf.as_mut_ptr(),
                            )
                        };
                        if ret == 0 {
                            let pages_per_thp = GUEST_MEMORY_ALIGNMENT / page_size;
                            let words_per_thp = pages_per_thp / 64;
                            for (chunk_idx, chunk_bytes) in mincore_buf[..num_pages]
                                .chunks_exact(pages_per_thp)
                                .enumerate()
                            {
                                // Single-pass 8-byte-at-a-time SWAR check for untouched or fully
                                // populated 2 MiB anonymous THP chunk.
                                let mut any_bits = 0u64;
                                let mut all_bits = 0x0101_0101_0101_0101u64;
                                for &c in chunk_bytes.as_chunks::<8>().0 {
                                    let v = u64::from_ne_bytes(c) & 0x0101_0101_0101_0101;
                                    any_bits |= v;
                                    all_bits &= v;
                                }
                                if any_bits == 0 {
                                    continue;
                                }
                                let w_base = chunk_idx * words_per_thp;
                                if all_bits == 0x0101_0101_0101_0101 {
                                    for w in &mut words[w_base..w_base + words_per_thp] {
                                        *w = u64::MAX;
                                    }
                                } else {
                                    for (w_off, w_bytes) in
                                        chunk_bytes.as_chunks::<64>().0.iter().enumerate()
                                    {
                                        let mut mask = 0u64;
                                        for (b_idx, &v) in w_bytes.iter().enumerate() {
                                            if (v & 1) != 0 {
                                                mask |= 1u64 << b_idx;
                                            }
                                        }
                                        words[w_base + w_off] |= mask;
                                    }
                                }
                            }
                        } else {
                            words.fill(u64::MAX);
                        }
                    }
                }
                continue;
            }
            for (i, (mem_slot, plugged)) in region.slots().enumerate() {
                if plugged {
                    let log = read_log(&mem_slot)?;
                    let words = &mut region_bitmap[region.slot_words(i)];
                    assert_eq!(log.len(), words.len());
                    for (word, bits) in words.iter_mut().zip(log) {
                        *word |= bits;
                    }
                }
            }
        }
        Ok(())
    }

    /// Marks dirty again every page set in `dirty_bitmap`.
    fn store_dirty_bitmap(&self, dirty_bitmap: &DirtyBitmap) {
        for (region, region_bitmap) in self.iter().zip(dirty_bitmap) {
            if let Some(bitmap) = (**region).bitmap() {
                set_bits(bitmap, region_bitmap);
            }
        }
    }

    fn try_for_each_region_in_range<F>(
        &self,
        addr: GuestAddress,
        range_len: usize,
        mut f: F,
    ) -> Result<(), GuestMemoryError>
    where
        F: FnMut(&GuestRegionMmapExt, MemoryRegionAddress, usize) -> Result<(), GuestMemoryError>,
    {
        let mut cur = addr;
        let mut remaining = range_len;

        // iterate over all adjacent consecutive regions in range
        while let Some(region) = self.find_region(cur) {
            let start = region.to_region_addr(cur).unwrap();
            let len = std::cmp::min(
                // remaining bytes inside the region
                u64_to_usize(region.len() - start.raw_value()),
                // remaning bytes to discard
                remaining,
            );

            f(region, start, len)?;

            remaining -= len;
            if remaining == 0 {
                return Ok(());
            }

            cur = cur
                .checked_add(len as u64)
                .ok_or(GuestMemoryError::GuestAddressOverflow)?;
        }
        // if we exit the loop because we didn't find a region, return an error
        Err(GuestMemoryError::InvalidGuestAddress(cur))
    }

    fn discard_range(&self, addr: GuestAddress, range_len: usize) -> Result<(), GuestMemoryError> {
        self.try_for_each_region_in_range(addr, range_len, |region, start, len| {
            region.discard_range(start, len)
        })
    }

    fn check_range_plugged(&self, addr: GuestAddress, len: usize) -> Result<(), GuestMemoryError> {
        self.try_for_each_region_in_range(addr, len, |region, offset, chunk_len| {
            region.check_range_plugged(offset, chunk_len)
        })
    }

    fn is_rollback_eligible(&self) -> bool {
        self.num_regions() > 0
            && self
                .iter()
                .all(|region| region.is_file_backed_private() && (**region).bitmap().is_some())
    }

    fn revert_dirty_pages(&self, dirty_bitmap: &DirtyBitmap) -> Result<u64, MemoryError> {
        revert_dirty_pages_with_workers(self, dirty_bitmap, 0, |_batch, _ranges, vmm_work| {
            vmm_work()
        })
    }
}

/// Reverts private copy-on-write pages listed in `dirty_bitmap`, optionally offloading a
/// slice of file-backed copy/zero tasks to paused vCPU worker threads while the calling thread
/// executes its own slice and `MADV_DONTNEED`.
pub(crate) fn revert_dirty_pages_with_workers<F>(
    mem: &GuestMemoryMmap,
    dirty_bitmap: &DirtyBitmap,
    vcpu_worker_count: usize,
    dispatch_and_wait: F,
) -> Result<u64, MemoryError>
where
    F: FnOnce(
        &Arc<MemoryRevertBatch>,
        &[(usize, usize)],
        &mut dyn FnMut() -> Result<(), MemoryError>,
    ) -> Result<(), MemoryError>,
{
    let page_size = host_page_size();
    assert_eq!(dirty_bitmap.len(), mem.num_regions());

    let mut total_dirty_pages: u64 = 0;
    let mut iovecs: Vec<libc::iovec> = Vec::with_capacity(32);
    let mut copy_tasks: Vec<MemoryRevertCopyTask> = Vec::with_capacity(256);
    let mut slot_guards = Vec::with_capacity(mem.num_regions());

    const SMALL_FILE_EXTENT_MAX_PAGES: usize = 64;
    const MEMCPY_BUDGET_PAGES: usize = 1024;
    const FALLBACK_MEMCPY_BUDGET_PAGES: usize = 512;
    const MAX_FILE_GAP_PAGES: usize = 8;
    const COPY_TASK_CHUNK_PAGES: usize = 64;

    for (region, region_bitmap) in mem.iter().zip(dirty_bitmap) {
        assert_eq!(
            region_bitmap.len(),
            (region.size() / page_size).div_ceil(64)
        );
        for (slot_idx, (mem_slot, plugged)) in region.slots().enumerate() {
            if !plugged {
                continue;
            }
            let slot_len = mem_slot.slice.len();
            let slot_pages = slot_len / page_size;
            let slot_bitmap = &region_bitmap[region.slot_words(slot_idx)];
            let extents = coalesce_dirty_extents(slot_bitmap, slot_pages);
            if extents.is_empty() {
                continue;
            }

            total_dirty_pages += extents.iter().map(|&(_, cnt)| cnt as u64).sum::<u64>();
            let ptr_guard = mem_slot.slice.ptr_guard_mut();
            let slot_base = ptr_guard.as_ptr();
            slot_guards.push(ptr_guard);
            let anon_thp = &region.inner.anon_thp_chunks;
            let ro_view = region.inner.ro_backing_view.as_ref();
            let zero_pages = &region.inner.file_zero_pages;

            let push_file_extent_tasks = |tasks: &mut Vec<MemoryRevertCopyTask>,
                                          ro: &ReadOnlyBackingView,
                                          start_page: usize,
                                          end_page: usize|
             -> usize {
                let is_zero = |p: usize| -> bool {
                    zero_pages
                        .get(p / 64)
                        .is_some_and(|&w| (w & (1u64 << (p % 64))) != 0)
                };
                let mut z_pages = 0usize;
                let mut cur = start_page;
                while cur < end_page {
                    let zero_run = is_zero(cur);
                    let run_start = cur;
                    cur += 1;
                    while cur < end_page && is_zero(cur) == zero_run {
                        cur += 1;
                    }
                    if zero_run {
                        z_pages += cur - run_start;
                    }
                    let mut chunk_start = run_start;
                    while chunk_start < cur {
                        let chunk_end = (chunk_start + COPY_TASK_CHUNK_PAGES).min(cur);
                        let byte_offset = chunk_start * page_size;
                        let byte_len = (chunk_end - chunk_start) * page_size;
                        // SAFETY: `slot_base` covers `slot_len` bytes and `ro.ptr` covers at
                        // least `slot_len` bytes, with `byte_offset + byte_len <= slot_len`.
                        unsafe {
                            tasks.push(MemoryRevertCopyTask {
                                src_ptr: if zero_run {
                                    std::ptr::null()
                                } else {
                                    ro.ptr.add(byte_offset)
                                },
                                dst_ptr: slot_base.add(byte_offset),
                                len: byte_len,
                            });
                        }
                        chunk_start = chunk_end;
                    }
                }
                z_pages
            };

            if !anon_thp.is_empty() && region.slot_size == region.size() {
                let pages_per_thp = GUEST_MEMORY_ALIGNMENT / page_size;
                let mut dirty_thp = vec![false; anon_thp.len()];
                let mut exact_file_extents: Vec<(usize, usize)> = Vec::new();
                let mut file_dirty_pages = 0usize;

                for (start_page, page_cnt) in extents {
                    let mut cur = start_page;
                    let end = start_page + page_cnt;
                    while cur < end {
                        let chunk = cur / pages_per_thp;
                        let chunk_end = ((chunk + 1) * pages_per_thp).min(end);
                        if anon_thp.get(chunk).copied().unwrap_or(false) {
                            dirty_thp[chunk] = true;
                        } else {
                            if let Some(last) = exact_file_extents.last_mut()
                                && last.1 == cur
                            {
                                last.1 = chunk_end;
                            } else {
                                exact_file_extents.push((cur, chunk_end));
                            }
                            file_dirty_pages += chunk_end - cur;
                        }
                        cur = chunk_end;
                    }
                }

                // 1. Always discard dirty 2 MiB `anon_thp` sparse holes via `MADV_DONTNEED`.
                let thp_iov_start = iovecs.len();
                let mut c = 0usize;
                while c < dirty_thp.len() {
                    if !dirty_thp[c] {
                        c += 1;
                        continue;
                    }
                    let start_c = c;
                    while c < dirty_thp.len() && dirty_thp[c] {
                        c += 1;
                    }
                    let byte_offset = start_c * GUEST_MEMORY_ALIGNMENT;
                    let byte_len = (c - start_c) * GUEST_MEMORY_ALIGNMENT;
                    // SAFETY: `start_c..c` are valid 2 MiB-aligned anonymous hole chunks
                    // inside this guest memory slot; vCPUs are paused.
                    let iov_base = unsafe { slot_base.add(byte_offset).cast() };
                    iovecs.push(libc::iovec {
                        iov_base,
                        iov_len: byte_len,
                    });
                }
                let thp_iov_count = iovecs.len() - thp_iov_start;

                // 2. Hybrid file-backed revert: queue small/medium extents (`<= 256 KiB`, up to
                // 4 MiB total) for parallel in-place copy/zero restoration and batch larger
                // contiguous extents into `process_madvise(MADV_DONTNEED)` alongside `anon_thp`.
                let mut memcpy_pages = 0usize;
                let mut zeroed_pages = 0usize;
                let mut large_file_extents: Vec<(usize, usize)> = Vec::with_capacity(16);
                let can_memcpy = ro_view.is_some_and(|ro| ro.len >= slot_len);
                let small_candidates_total: usize = if can_memcpy {
                    exact_file_extents
                        .iter()
                        .map(|&(s, e)| e - s)
                        .filter(|&cnt| cnt <= SMALL_FILE_EXTENT_MAX_PAGES)
                        .sum()
                } else {
                    0
                };
                if can_memcpy && small_candidates_total <= MEMCPY_BUDGET_PAGES {
                    let ro = ro_view.unwrap();
                    for (start_page, end_page) in exact_file_extents {
                        let cnt = end_page - start_page;
                        if cnt <= SMALL_FILE_EXTENT_MAX_PAGES {
                            zeroed_pages +=
                                push_file_extent_tasks(&mut copy_tasks, ro, start_page, end_page);
                            memcpy_pages += cnt;
                        } else {
                            large_file_extents.push((start_page, end_page));
                        }
                    }
                } else if can_memcpy {
                    let ro = ro_view.unwrap();
                    let mut hist = [0usize; SMALL_FILE_EXTENT_MAX_PAGES + 1];
                    for &(s, e) in &exact_file_extents {
                        let cnt = e - s;
                        if cnt <= SMALL_FILE_EXTENT_MAX_PAGES {
                            hist[cnt] += cnt;
                        }
                    }
                    let mut acc = 0usize;
                    let mut full_tier = 0usize;
                    for (sz, &pages) in hist
                        .iter()
                        .enumerate()
                        .take(SMALL_FILE_EXTENT_MAX_PAGES + 1)
                        .skip(1)
                    {
                        if acc + pages <= MEMCPY_BUDGET_PAGES {
                            acc += pages;
                            full_tier = sz;
                        } else {
                            break;
                        }
                    }
                    let mut partial_budget = MEMCPY_BUDGET_PAGES - acc;
                    for (start_page, end_page) in exact_file_extents {
                        let cnt = end_page - start_page;
                        if cnt <= full_tier {
                            zeroed_pages +=
                                push_file_extent_tasks(&mut copy_tasks, ro, start_page, end_page);
                            memcpy_pages += cnt;
                        } else if cnt == full_tier + 1 && cnt <= partial_budget {
                            zeroed_pages +=
                                push_file_extent_tasks(&mut copy_tasks, ro, start_page, end_page);
                            memcpy_pages += cnt;
                            partial_budget -= cnt;
                        } else {
                            large_file_extents.push((start_page, end_page));
                        }
                    }
                } else {
                    large_file_extents = exact_file_extents;
                }

                // Coalesce remaining large `MADV_DONTNEED` file extents across tiny gaps
                // (`<= MAX_FILE_GAP_PAGES`) without crossing into `anon_thp` chunks.
                let mut coalesced: Vec<(usize, usize)> = Vec::with_capacity(8);
                for (start_page, end_page) in large_file_extents {
                    let chunk = start_page / pages_per_thp;
                    if let Some(last) = coalesced.last_mut()
                        && start_page >= last.1
                        && (start_page - last.1) <= MAX_FILE_GAP_PAGES
                        && {
                            let prev_chunk = (last.1 - 1) / pages_per_thp;
                            chunk == prev_chunk
                                || prev_chunk + 1 >= anon_thp.len()
                                || !anon_thp[prev_chunk + 1..=chunk.min(anon_thp.len() - 1)]
                                    .iter()
                                    .any(|&is_thp| is_thp)
                        }
                    {
                        last.1 = end_page;
                    } else {
                        coalesced.push((start_page, end_page));
                    }
                }
                let file_iov_start = iovecs.len();
                for (start_page, end_page) in coalesced {
                    let byte_offset = start_page * page_size;
                    let byte_len = (end_page - start_page) * page_size;
                    // SAFETY: `[start_page, end_page)` lies within file-backed ranges of
                    // this guest memory slot; vCPUs are paused.
                    let iov_base = unsafe { slot_base.add(byte_offset).cast() };
                    iovecs.push(libc::iovec {
                        iov_base,
                        iov_len: byte_len,
                    });
                }
                let file_iov_count = iovecs.len() - file_iov_start;
                crate::logger::debug!(
                    "revert_dirty_pages: thp_iovs={thp_iov_count} file_iovs={file_iov_count} \
                     file_dirty_pages={file_dirty_pages} memcpy_pages={memcpy_pages} \
                     zeroed_pages={zeroed_pages} total_dirty_pages={total_dirty_pages}"
                );
            } else if let Some(ro) = ro_view
                && region.slot_size == region.size()
                && ro.len >= slot_len
                && extents.iter().map(|&(_, cnt)| cnt).sum::<usize>()
                    <= FALLBACK_MEMCPY_BUDGET_PAGES
            {
                for (start_page, page_cnt) in extents {
                    let _ = push_file_extent_tasks(
                        &mut copy_tasks,
                        ro,
                        start_page,
                        start_page + page_cnt,
                    );
                }
            } else if extents.len() > MADV_EXTENT_THRESHOLD {
                // SAFETY: `slot_base` and `slot_len` cover an existing page-aligned
                // `MAP_PRIVATE` file-backed guest memory slot; vCPUs are paused.
                iovecs.push(libc::iovec {
                    iov_base: slot_base.cast(),
                    iov_len: slot_len,
                });
            } else {
                for (start_page, page_cnt) in extents {
                    let byte_offset = start_page * page_size;
                    let byte_len = page_cnt * page_size;
                    // SAFETY: `coalesce_dirty_extents` bounds `start_page + page_cnt <=
                    // slot_pages`, so `slot_base.add(byte_offset)` + `byte_len` is page-aligned
                    // and within this `MAP_PRIVATE` file-backed guest memory slot; vCPUs are
                    // paused.
                    let iov_base = unsafe { slot_base.add(byte_offset).cast() };
                    iovecs.push(libc::iovec {
                        iov_base,
                        iov_len: byte_len,
                    });
                }
            }
        }
    }

    if copy_tasks.is_empty() && iovecs.is_empty() {
        return Ok(total_dirty_pages);
    }

    let madv_bytes: usize = iovecs.iter().map(|iov| iov.iov_len).sum();
    let (vcpu_ranges, (vmm_start, vmm_end)) =
        partition_copy_tasks_for_workers(&copy_tasks, vcpu_worker_count, madv_bytes, page_size);
    let batch = Arc::new(MemoryRevertBatch { tasks: copy_tasks });
    let mut vmm_work = || -> Result<(), MemoryError> {
        if !iovecs.is_empty() {
            madvise_dontneed_batch(&iovecs)?;
        }
        execute_revert_copy_tasks(&batch.tasks[vmm_start..vmm_end]);
        Ok(())
    };

    dispatch_and_wait(&batch, &vcpu_ranges, &mut vmm_work)?;
    drop(slot_guards);
    Ok(total_dirty_pages)
}

fn create_memfd(
    mem_size: u64,
    hugetlb_size: Option<memfd::HugetlbSize>,
) -> Result<memfd::Memfd, MemoryError> {
    // Create a memfd.
    let opts = memfd::MemfdOptions::default()
        .hugetlb(hugetlb_size)
        .allow_sealing(true);
    let mem_file = opts.create("guest_mem").map_err(MemoryError::Memfd)?;

    // Resize to guest mem size.
    mem_file
        .as_file()
        .set_len(mem_size)
        .map_err(MemoryError::MemfdSetLen)?;

    // Add seals to prevent further resizing.
    let mut seals = memfd::SealsHashSet::new();
    seals.insert(memfd::FileSeal::SealShrink);
    seals.insert(memfd::FileSeal::SealGrow);
    mem_file.add_seals(&seals).map_err(MemoryError::Memfd)?;

    // Prevent further sealing changes.
    mem_file
        .add_seal(memfd::FileSeal::SealSeal)
        .map_err(MemoryError::Memfd)?;

    Ok(mem_file)
}

/// Test utilities
pub mod test_utils {
    use super::*;

    /// Converts a vec of GuestRegionMmap into a GuestMemoryMmap using GuestRegionMmapExt
    pub fn into_region_ext(regions: Vec<GuestRegionMmap>) -> GuestMemoryMmap {
        GuestMemoryMmap::from_regions(
            regions
                .into_iter()
                .zip(0u32..) // assign dummy slots
                .map(|(region, slot)| GuestRegionMmapExt::dram_from_mmap_region(region, slot))
                .collect(),
        )
        .unwrap()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::undocumented_unsafe_blocks)]

    use std::collections::HashMap;
    use std::io::{Read, Seek, Write};
    use std::os::unix::fs::{FileExt, MetadataExt};

    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::arch::host_page_size;
    use crate::snapshot::Snapshot;
    use crate::test_utils::single_region_mem;
    use crate::utils::mib_to_bytes;
    use crate::vstate::memory::test_utils::into_region_ext;

    #[test]
    fn test_anonymous() {
        for dirty_page_tracking in [true, false] {
            let region_size = 0x10000;
            let regions = vec![
                (GuestAddress(0x0), region_size),
                (GuestAddress(0x10000), region_size),
                (GuestAddress(0x20000), region_size),
                (GuestAddress(0x30000), region_size),
            ];

            let guest_memory =
                anonymous(&regions, dirty_page_tracking, HugePageConfig::None).unwrap();
            guest_memory.iter().for_each(|region| {
                assert_eq!(region.bitmap().is_some(), dirty_page_tracking);
            });
        }
    }

    #[test]
    fn test_snapshot_file_success() {
        for dirty_page_tracking in [true, false] {
            let page_size = 0x1000;
            let mut file = TempFile::new().unwrap().into_file();
            file.set_len(page_size as u64).unwrap();
            file.write_all(&vec![0x42u8; page_size]).unwrap();

            let regions = vec![(GuestAddress(0), page_size)];
            let guest_regions =
                snapshot_file(file, &regions, dirty_page_tracking, HugePageConfig::None).unwrap();
            assert_eq!(guest_regions.len(), 1);
            guest_regions.iter().for_each(|region| {
                assert_eq!(region.bitmap().is_some(), dirty_page_tracking);
            });
        }
    }

    #[test]
    fn test_snapshot_file_multiple_regions() {
        let page_size = 0x1000;
        let total_size = 3 * page_size;
        let mut file = TempFile::new().unwrap().into_file();
        file.set_len(total_size as u64).unwrap();
        file.write_all(&vec![0x42u8; total_size]).unwrap();

        let regions = vec![
            (GuestAddress(0), page_size),
            (GuestAddress(0x10000), page_size),
            (GuestAddress(0x20000), page_size),
        ];
        let guest_regions = snapshot_file(file, &regions, false, HugePageConfig::None).unwrap();
        assert_eq!(guest_regions.len(), 3);
    }

    #[test]
    fn test_snapshot_file_offset_too_large() {
        let page_size = 0x1000;
        let mut file = TempFile::new().unwrap().into_file();
        file.set_len(page_size as u64).unwrap();
        file.write_all(&vec![0x42u8; page_size]).unwrap();

        let regions = vec![(GuestAddress(0), 2 * page_size)];
        let result = snapshot_file(file, &regions, false, HugePageConfig::None);
        assert!(matches!(result.unwrap_err(), MemoryError::OffsetTooLarge));
    }

    #[test]
    fn test_memfd_backing_size_overflow() {
        let mut backing = MemfdBacking::new(0x1000, HugePageConfig::None).unwrap();

        assert!(matches!(
            backing.allocate(&[(GuestAddress(0), 0x1001)], false, HugePageConfig::None),
            Err(MemoryError::OffsetTooLarge)
        ));
    }

    #[test]
    #[should_panic(expected = "regions should be allocated in increasing order")]
    fn test_memfd_backing_guest_address_order_across_calls() {
        let page_size = host_page_size();
        let mut backing = MemfdBacking::new(2 * page_size as u64, HugePageConfig::None).unwrap();

        backing
            .allocate(
                &[(GuestAddress(0x2000), page_size)],
                false,
                HugePageConfig::None,
            )
            .unwrap();
        // Starts below the end of the previous region.
        let _ = backing.allocate(
            &[(GuestAddress(0x1000), page_size)],
            false,
            HugePageConfig::None,
        );
    }

    #[test]
    #[should_panic(expected = "regions should be allocated in increasing order")]
    fn test_memfd_backing_guest_address_order_single_call() {
        let page_size = host_page_size();
        let mut backing = MemfdBacking::new(2 * page_size as u64, HugePageConfig::None).unwrap();

        // Out of order within a single call.
        let _ = backing.allocate(
            &[
                (GuestAddress(0x2000), page_size),
                (GuestAddress(0x1000), page_size),
            ],
            false,
            HugePageConfig::None,
        );
    }

    #[test]
    fn test_memfd_backing_is_a_snapshot_file() {
        let page_size = host_page_size();
        // Two DRAM regions with a gap between them, then a hotplug region.
        let layout = [
            (GuestAddress(0), 2 * page_size),
            (GuestAddress(0x1_0000), 3 * page_size),
            (GuestAddress(0x10_0000), 4 * page_size),
        ];
        let total = 9 * page_size;
        let mut backing = MemfdBacking::new(total as u64, HugePageConfig::None).unwrap();
        let regions = backing
            .allocate(&layout, false, HugePageConfig::None)
            .unwrap();
        let guest_memory = into_region_ext(regions);

        // Each region sits in the memfd where a full snapshot would put it.
        let mut offset = 0;
        for region in guest_memory.iter() {
            let file_offset = region.file_offset().unwrap();
            assert_eq!(file_offset.file().as_raw_fd(), backing.file.as_raw_fd());
            assert_eq!(file_offset.start(), offset);
            offset += region.len();
        }
        assert_eq!(offset, total as u64);

        // So a full snapshot written by Firecracker is byte for byte the memfd.
        for (value, &(addr, size)) in (1u8..).zip(layout.iter()) {
            guest_memory.write(&vec![value; size], addr).unwrap();
        }
        let mut memory_file = TempFile::new().unwrap().into_file();
        guest_memory.dump(&mut memory_file).unwrap();
        let mut dumped = Vec::new();
        memory_file.rewind().unwrap();
        memory_file.read_to_end(&mut dumped).unwrap();
        let mut memfd_contents = vec![0u8; total];
        backing.file.read_exact_at(&mut memfd_contents, 0).unwrap();
        assert_eq!(dumped, memfd_contents);
    }

    #[test]
    fn test_mark_dirty_host() {
        let page_size = host_page_size();
        let region_size = page_size * 3;

        let regions = vec![
            (GuestAddress(0), region_size),                  // pages 0-2
            (GuestAddress(region_size as u64), region_size), // pages 3-5
        ];
        let mem = into_region_ext(anonymous(&regions, true, HugePageConfig::None).unwrap());
        let dirty_at = |page: usize| {
            mem.get_slices(GuestAddress((page * page_size) as u64), 1)
                .flatten()
                .all(|slice| slice.bitmap().dirty_at(0))
        };
        let host_ptr = |page: usize, offset: usize| {
            mem.get_slice(GuestAddress((page * page_size) as u64), 1)
                .unwrap()
                .ptr_guard()
                .as_ptr()
                .wrapping_add(offset)
        };

        // Marking through a host pointer lands on the page it maps, and only that one.
        mark_dirty_host(&mem, host_ptr(1, 100), 10);
        assert!(!dirty_at(0));
        assert!(dirty_at(1));
        assert!(!dirty_at(2));

        // The second region has its own bitmap, indexed from its own start.
        mem.reset_dirty();
        mark_dirty_host(&mem, host_ptr(4, 0), page_size + 1);
        assert!(!dirty_at(3));
        assert!(dirty_at(4));
        assert!(dirty_at(5));

        // A range reaching exactly the end of a region is fine.
        mem.reset_dirty();
        mark_dirty_host(&mem, host_ptr(2, page_size - 1), 1);
        assert!(!dirty_at(1));
        assert!(dirty_at(2));
        assert!(!dirty_at(3));

        // Empty ranges mark nothing, wherever they point.
        mem.reset_dirty();
        mark_dirty_host(&mem, host_ptr(1, 0), 0);
        mark_dirty_host(&mem, host_ptr(2, page_size), 0);
        mark_dirty_host(&mem, std::ptr::null(), 0);
        assert!(!(0..6).any(dirty_at));
    }

    #[test]
    #[should_panic(expected = "is not within a single guest memory region")]
    fn test_mark_dirty_host_crossing_region_end() {
        let page_size = host_page_size();
        let mem = into_region_ext(
            anonymous(&[(GuestAddress(0), page_size)], true, HugePageConfig::None).unwrap(),
        );
        let ptr = mem
            .get_slice(GuestAddress(0), 1)
            .unwrap()
            .ptr_guard()
            .as_ptr();
        mark_dirty_host(&mem, ptr.wrapping_add(page_size - 1), 2);
    }

    #[test]
    #[should_panic(expected = "is not within a single guest memory region")]
    fn test_mark_dirty_host_outside_guest_memory() {
        let page_size = host_page_size();
        let mem = into_region_ext(
            anonymous(&[(GuestAddress(0), page_size)], true, HugePageConfig::None).unwrap(),
        );
        let host_buf = vec![0u8; page_size];
        mark_dirty_host(&mem, host_buf.as_ptr(), 1);
    }

    #[test]
    fn test_mark_dirty() {
        let page_size = host_page_size();
        let region_size = page_size * 3;

        let regions = vec![
            (GuestAddress(0), region_size),                      // pages 0-2
            (GuestAddress(region_size as u64), region_size),     // pages 3-5
            (GuestAddress(region_size as u64 * 2), region_size), // pages 6-8
        ];
        let guest_memory =
            into_region_ext(anonymous(&regions, true, HugePageConfig::None).unwrap());

        let dirty_map = [
            // page 0: not dirty
            (0, page_size, false),
            // pages 1-2: dirty range in one region
            (page_size, page_size * 2, true),
            // page 3: not dirty
            (page_size * 3, page_size, false),
            // pages 4-7: dirty range across 2 regions,
            (page_size * 4, page_size * 4, true),
            // page 8: not dirty
            (page_size * 8, page_size, false),
        ];

        // Mark dirty memory
        for (addr, len, dirty) in &dirty_map {
            if *dirty {
                guest_memory.mark_dirty(GuestAddress(*addr as u64), *len);
            }
        }

        // Check that the dirty memory was set correctly
        for (addr, len, dirty) in &dirty_map {
            for slice in guest_memory
                .get_slices(GuestAddress(*addr as u64), *len)
                .flatten()
            {
                for i in 0..slice.len() {
                    assert_eq!(slice.bitmap().dirty_at(i), *dirty);
                }
            }
        }
    }

    fn check_serde<M: GuestMemoryExtension>(guest_memory: &M) {
        let original_state = guest_memory.describe();

        // Test direct bitcode serialization
        let serialized_data = bitcode::serialize(&original_state).unwrap();
        let restored_state: GuestMemoryState = bitcode::deserialize(&serialized_data).unwrap();
        assert_eq!(original_state, restored_state);

        // Test with Snapshot wrapper
        let snapshot_data = bitcode::serialize(&Snapshot::new(original_state.clone())).unwrap();
        let restored_snapshot = Snapshot::load_without_crc_check(&snapshot_data).unwrap();
        assert_eq!(original_state, restored_snapshot.data);
    }

    #[test]
    fn test_serde() {
        let page_size = host_page_size();
        let region_size = page_size * 3;

        // Test with a single region
        let guest_memory = into_region_ext(
            anonymous(
                &[(GuestAddress(0), region_size)],
                false,
                HugePageConfig::None,
            )
            .unwrap(),
        );
        check_serde(&guest_memory);

        // Test with some regions
        let regions = vec![
            (GuestAddress(0), region_size),                      // pages 0-2
            (GuestAddress(region_size as u64), region_size),     // pages 3-5
            (GuestAddress(region_size as u64 * 2), region_size), // pages 6-8
        ];
        let guest_memory =
            into_region_ext(anonymous(&regions, true, HugePageConfig::None).unwrap());
        check_serde(&guest_memory);
    }

    #[test]
    fn test_describe() {
        let page_size: usize = host_page_size();

        // Two regions of one page each, with a one page gap between them.
        let mem_regions = [
            (GuestAddress(0), page_size),
            (GuestAddress(page_size as u64 * 2), page_size),
        ];
        let guest_memory =
            into_region_ext(anonymous(&mem_regions, true, HugePageConfig::None).unwrap());

        let expected_memory_state = GuestMemoryState {
            regions: vec![
                GuestMemoryRegionState {
                    base_address: 0,
                    size: page_size,
                    region_type: GuestRegionType::Dram,
                    plugged: vec![true],
                },
                GuestMemoryRegionState {
                    base_address: page_size as u64 * 2,
                    size: page_size,
                    region_type: GuestRegionType::Dram,
                    plugged: vec![true],
                },
            ],
        };

        let actual_memory_state = guest_memory.describe();
        assert_eq!(expected_memory_state, actual_memory_state);

        // Two regions of three pages each, with a one page gap between them.
        let mem_regions = [
            (GuestAddress(0), page_size * 3),
            (GuestAddress(page_size as u64 * 4), page_size * 3),
        ];
        let guest_memory =
            into_region_ext(anonymous(&mem_regions, true, HugePageConfig::None).unwrap());

        let expected_memory_state = GuestMemoryState {
            regions: vec![
                GuestMemoryRegionState {
                    base_address: 0,
                    size: page_size * 3,
                    region_type: GuestRegionType::Dram,
                    plugged: vec![true],
                },
                GuestMemoryRegionState {
                    base_address: page_size as u64 * 4,
                    size: page_size * 3,
                    region_type: GuestRegionType::Dram,
                    plugged: vec![true],
                },
            ],
        };

        let actual_memory_state = guest_memory.describe();
        assert_eq!(expected_memory_state, actual_memory_state);
    }

    #[test]
    fn test_dump() {
        let page_size = host_page_size();

        // Two regions of two pages each, with a one page gap between them.
        let region_1_address = GuestAddress(0);
        let region_2_address = GuestAddress(page_size as u64 * 3);
        let region_size = page_size * 2;
        let mem_regions = [
            (region_1_address, region_size),
            (region_2_address, region_size),
        ];
        let guest_memory =
            into_region_ext(anonymous(&mem_regions, true, HugePageConfig::None).unwrap());
        // Check that Firecracker bitmap is clean.
        guest_memory.iter().for_each(|r| {
            assert!(!r.bitmap().dirty_at(0));
            assert!(!r.bitmap().dirty_at(1));
        });

        // Fill the first region with 1s and the second with 2s.
        let first_region = vec![1u8; region_size];
        guest_memory.write(&first_region, region_1_address).unwrap();

        let second_region = vec![2u8; region_size];
        guest_memory
            .write(&second_region, region_2_address)
            .unwrap();

        let memory_state = guest_memory.describe();

        // dump the full memory.
        let mut memory_file = TempFile::new().unwrap().into_file();
        guest_memory.dump(&mut memory_file).unwrap();

        let restored_guest_memory = into_region_ext(
            snapshot_file(
                memory_file,
                &memory_state.regions(),
                false,
                HugePageConfig::None,
            )
            .unwrap(),
        );

        // Check that the region contents are the same.
        let mut restored_region = vec![0u8; page_size * 2];
        restored_guest_memory
            .read(restored_region.as_mut_slice(), region_1_address)
            .unwrap();
        assert_eq!(first_region, restored_region);

        restored_guest_memory
            .read(restored_region.as_mut_slice(), region_2_address)
            .unwrap();
        assert_eq!(second_region, restored_region);
    }

    #[test]
    fn test_dump_dirty() {
        let page_size = host_page_size();

        // Two regions of two pages each, with a one page gap between them.
        let region_1_address = GuestAddress(0);
        let region_2_address = GuestAddress(page_size as u64 * 3);
        let region_size = page_size * 2;
        let mem_regions = [
            (region_1_address, region_size),
            (region_2_address, region_size),
        ];
        let guest_memory =
            into_region_ext(anonymous(&mem_regions, true, HugePageConfig::None).unwrap());
        // Check that Firecracker bitmap is clean.
        guest_memory.iter().for_each(|r| {
            assert!(!r.bitmap().dirty_at(0));
            assert!(!r.bitmap().dirty_at(1));
        });

        // Fill the first region with 1s and the second with 2s.
        let first_region = vec![1u8; region_size];
        guest_memory.write(&first_region, region_1_address).unwrap();

        let second_region = vec![2u8; region_size];
        guest_memory
            .write(&second_region, region_2_address)
            .unwrap();

        // Firecracker Dirty Bitmap after the writes:
        // First region pages: [dirty, dirty]
        // Second region pages: [dirty, dirty]

        let memory_state = guest_memory.describe();

        // KVM dirty bitmap:
        // First region pages: [dirty, clean]
        // Second region pages: [clean, dirty]
        let mut kvm_logs = vec![vec![0b01], vec![0b10]];

        let take = |kvm_logs: &[Vec<u64>]| {
            let mut dirty_bitmap = guest_memory.take_dirty();
            guest_memory
                .merge_slot_kvm_dirty_logs(&mut dirty_bitmap, |mem_slot| {
                    Ok::<_, ()>(kvm_logs[mem_slot.slot as usize].clone())
                })
                .unwrap();
            dirty_bitmap
        };

        let mut file = TempFile::new().unwrap().into_file();
        guest_memory
            .dump_dirty(&mut file, &take(&kvm_logs))
            .unwrap();

        // We can restore from this because this is the first dirty dump.
        let restored_guest_memory = into_region_ext(
            snapshot_file(file, &memory_state.regions(), false, HugePageConfig::None).unwrap(),
        );

        // Check that the region contents are the same.
        let mut restored_region = vec![0u8; region_size];
        restored_guest_memory
            .read(restored_region.as_mut_slice(), region_1_address)
            .unwrap();
        assert_eq!(first_region, restored_region);

        restored_guest_memory
            .read(restored_region.as_mut_slice(), region_2_address)
            .unwrap();
        assert_eq!(second_region, restored_region);

        // Dirty the memory and dump again
        let file = TempFile::new().unwrap();
        let mut reader = file.into_file();
        let zeros = vec![0u8; page_size];
        let ones = vec![1u8; page_size];
        let twos = vec![2u8; page_size];

        // Firecracker Dirty Bitmap:
        // First region pages: [clean, dirty]
        // Second region pages: [clean, clean]
        guest_memory
            .write(&twos, GuestAddress(page_size as u64))
            .unwrap();
        // KVM dirty bitmap:
        // First region pages: [dirty, clean]
        // Second region pages: [clean, dirty]
        kvm_logs = vec![vec![0b01], vec![0b10]];

        guest_memory
            .dump_dirty(&mut reader, &take(&kvm_logs))
            .unwrap();

        // Check that only the dirty regions are dumped.
        let mut diff_file_content = Vec::new();
        let expected_file_contents = [
            ones.as_slice(),
            twos.as_slice(),
            zeros.as_slice(),
            twos.as_slice(),
        ]
        .concat();
        reader.seek(SeekFrom::Start(0)).unwrap();
        reader.read_to_end(&mut diff_file_content).unwrap();
        assert_eq!(expected_file_contents, diff_file_content);

        // Take a 3rd snapshot

        // Firecracker Dirty Bitmap:
        // First region pages: [dirty, clean]
        // Second region pages: [dirty, clean]
        guest_memory.write(&twos, region_1_address).unwrap();
        guest_memory.write(&ones, region_2_address).unwrap();
        // KVM dirty bitmap:
        // First region pages: [clean, clean]
        // Second region pages: [clean, clean]
        kvm_logs = vec![vec![0b00], vec![0b00]];

        let file = TempFile::new().unwrap();
        let logical_size = page_size as u64 * 4;
        file.as_file().set_len(logical_size).unwrap();

        let mut reader = file.into_file();
        guest_memory
            .dump_dirty(&mut reader, &take(&kvm_logs))
            .unwrap();

        // Check that only the dirty regions are dumped.
        let mut diff_file_content = Vec::new();
        // The resulting file is a sparse file with holes.
        let expected_file_contents = [
            twos.as_slice(),
            zeros.as_slice(), // hole
            ones.as_slice(),
            zeros.as_slice(), // hole
        ]
        .concat();
        reader.seek(SeekFrom::Start(0)).unwrap();
        reader.read_to_end(&mut diff_file_content).unwrap();

        assert_eq!(expected_file_contents, diff_file_content);

        // Make sure that only 2 of the pages are written in the file and the
        // other two are holes.
        let metadata = reader.metadata().unwrap();
        let physical_size = metadata.blocks() * 512;
        assert_eq!(physical_size, 2 * page_size as u64);
        assert_ne!(physical_size, logical_size);
    }

    #[test]
    fn test_dump_dirty_with_concurrent_writes() {
        let page_size = host_page_size();
        let pages = 64;
        let guest_memory = into_region_ext(
            anonymous(
                &[(GuestAddress(0), pages * page_size)],
                true,
                HugePageConfig::None,
            )
            .unwrap(),
        );
        let mut file = TempFile::new().unwrap().into_file();
        guest_memory.dump(&mut file).unwrap();
        let diff = |file: &mut File| {
            let dirty_bitmap = guest_memory.take_dirty();
            file.rewind().unwrap();
            guest_memory.dump_dirty(file, &dirty_bitmap).unwrap();
        };

        // A device keeps writing random pages while Diff snapshots are taken.
        let started = std::sync::Barrier::new(2);
        let stop = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                started.wait();
                let mut version = 0u64;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    version += 1;
                    let page = vmm_sys_util::rand::xor_pseudo_rng_u32() as usize % pages;
                    guest_memory
                        .write_obj(version, GuestAddress((page * page_size) as u64))
                        .unwrap();
                }
            });
            started.wait();
            for _ in 0..100 {
                diff(&mut file);
            }
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
        });

        // With the device stopped, one more snapshot must bring the file up to date.
        diff(&mut file);
        let mut memory = vec![0u8; pages * page_size];
        guest_memory.read(&mut memory, GuestAddress(0)).unwrap();
        let mut snapshot = vec![0u8; pages * page_size];
        file.read_exact_at(&mut snapshot, 0).unwrap();
        let stale: Vec<usize> = (0..pages)
            .filter(|page| {
                let range = page * page_size..(page + 1) * page_size;
                memory[range.clone()] != snapshot[range]
            })
            .collect();
        assert!(stale.is_empty(), "stale pages in the snapshot: {stale:?}");
    }

    #[test]
    fn test_take_dirty_with_concurrent_marks() {
        let page_size = host_page_size();
        let pages = 1 << 16;
        let guest_memory = into_region_ext(
            anonymous(
                &[(GuestAddress(0), pages * page_size)],
                true,
                HugePageConfig::None,
            )
            .unwrap(),
        );
        let take = || guest_memory.take_dirty().remove(0);

        // Each page is marked once, so a mark lost by a take never shows up in a later one.
        let run = || {
            let started = std::sync::Barrier::new(2);
            let marking = std::sync::atomic::AtomicBool::new(true);
            let mut taken = vec![0u64; pages / 64];
            let mut takes = 0;
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    started.wait();
                    for page in 0..pages {
                        guest_memory.mark_dirty(GuestAddress((page * page_size) as u64), 1);
                    }
                    marking.store(false, std::sync::atomic::Ordering::Release);
                });
                started.wait();
                while marking.load(std::sync::atomic::Ordering::Acquire) {
                    takes += 1;
                    for (all, word) in taken.iter_mut().zip(take()) {
                        *all |= word;
                    }
                }
            });
            for (all, word) in taken.iter_mut().zip(take()) {
                *all |= word;
            }
            let lost: Vec<usize> = (0..pages)
                .filter(|page| taken[page / 64] & (1 << (page % 64)) == 0)
                .collect();
            assert!(
                lost.is_empty(),
                "{} marks lost, first {:?}",
                lost.len(),
                lost.first()
            );
            takes
        };
        // A run whose takes missed the marking proves nothing, so it is repeated.
        assert!(
            (0..100).any(|_| run() > 1),
            "the takes never overlapped the marking"
        );
    }

    #[test]
    fn test_store_dirty_bitmap() {
        let page_size = host_page_size();

        // Two regions of three pages each, with a one page gap between them.
        let region_1_address = GuestAddress(0);
        let region_2_address = GuestAddress(page_size as u64 * 4);
        let region_size = page_size * 3;
        let mem_regions = [
            (region_1_address, region_size),
            (region_2_address, region_size),
        ];
        let guest_memory =
            into_region_ext(anonymous(&mem_regions, true, HugePageConfig::None).unwrap());

        // Check that Firecracker bitmap is clean.
        guest_memory.iter().for_each(|r| {
            assert!(!r.bitmap().dirty_at(0));
            assert!(!r.bitmap().dirty_at(page_size));
            assert!(!r.bitmap().dirty_at(page_size * 2));
        });

        guest_memory.store_dirty_bitmap(&vec![vec![0b101], vec![0b101]]);

        // Assert that the bitmap now reports as being dirty maching the dirty bitmap
        guest_memory.iter().for_each(|r| {
            assert!(r.bitmap().dirty_at(0));
            assert!(!r.bitmap().dirty_at(page_size));
            assert!(r.bitmap().dirty_at(page_size * 2));
        });
    }

    #[test]
    fn test_merge_slot_kvm_dirty_logs_keeps_logs_read_before_a_failure() {
        let page_size = host_page_size();
        let size = 3 * 64 * page_size;
        let region = anonymous(&[(GuestAddress(0), size)], true, HugePageConfig::None).unwrap();
        let state = GuestMemoryRegionState {
            base_address: 0,
            size,
            region_type: GuestRegionType::Hotpluggable,
            plugged: vec![true, true, true],
        };
        let region =
            GuestRegionMmapExt::from_state(region.into_iter().next().unwrap(), &state, 0).unwrap();
        let guest_memory = GuestMemoryMmap::from_regions(vec![region]).unwrap();

        let mut dirty_bitmap = guest_memory.take_dirty();
        let mut read = Vec::new();
        let result = guest_memory.merge_slot_kvm_dirty_logs(&mut dirty_bitmap, |mem_slot| {
            read.push(mem_slot.slot);
            match mem_slot.slot {
                0 => Ok(vec![0b1]),
                slot => Err(slot),
            }
        });

        assert_eq!(result, Err(1));
        assert_eq!(read, [0, 1]);
        assert_eq!(dirty_bitmap, [vec![0b1, 0, 0]]);
    }

    #[test]
    fn test_create_memfd() {
        let size_bytes = mib_to_bytes(1) as u64;

        let memfd = create_memfd(size_bytes, None).unwrap();

        assert_eq!(memfd.as_file().metadata().unwrap().len(), size_bytes);
        memfd.as_file().set_len(0x69).unwrap_err();

        let mut seals = memfd::SealsHashSet::new();
        seals.insert(memfd::FileSeal::SealGrow);
        memfd.add_seals(&seals).unwrap_err();
    }

    /// This asserts that $lhs matches $rhs.
    macro_rules! assert_match {
        ($lhs:expr, $rhs:pat) => {{ assert!(matches!($lhs, $rhs)) }};
    }

    #[test]
    fn test_discard_range() {
        let page_size: usize = 0x1000;
        let mem = single_region_mem(2 * page_size);

        // Fill the memory with ones.
        let ones = vec![1u8; 2 * page_size];
        mem.write(&ones[..], GuestAddress(0)).unwrap();

        // Remove the first page.
        mem.discard_range(GuestAddress(0), page_size).unwrap();

        // Check that the first page is zeroed.
        let mut actual_page = vec![0u8; page_size];
        mem.read(actual_page.as_mut_slice(), GuestAddress(0))
            .unwrap();
        assert_eq!(vec![0u8; page_size], actual_page);
        // Check that the second page still contains ones.
        mem.read(actual_page.as_mut_slice(), GuestAddress(page_size as u64))
            .unwrap();
        assert_eq!(vec![1u8; page_size], actual_page);

        // Malformed range: the len is too big.
        assert_match!(
            mem.discard_range(GuestAddress(0), 0x10000).unwrap_err(),
            GuestMemoryError::InvalidGuestAddress(_)
        );

        // Region not mapped.
        assert_match!(
            mem.discard_range(GuestAddress(0x10000), 0x10).unwrap_err(),
            GuestMemoryError::InvalidGuestAddress(_)
        );

        // Unaligned address is rejected.
        assert_match!(
            mem.discard_range(GuestAddress(0x20), page_size)
                .unwrap_err(),
            GuestMemoryError::InvalidGuestAddress(_)
        );

        // Range running past the end of the region.
        let region = mem.iter().next().unwrap();
        assert_match!(
            region
                .discard_range(MemoryRegionAddress(page_size as u64), 2 * page_size)
                .unwrap_err(),
            GuestMemoryError::InvalidGuestAddress(_)
        );
    }

    #[test]
    fn test_discard_range_on_file() {
        let page_size: usize = 0x1000;
        let mut memory_file = TempFile::new().unwrap().into_file();
        memory_file.set_len(2 * page_size as u64).unwrap();
        memory_file.write_all(&vec![2u8; 2 * page_size]).unwrap();
        let mem = into_region_ext(
            snapshot_file(
                memory_file,
                &[(GuestAddress(0), 2 * page_size)],
                false,
                HugePageConfig::None,
            )
            .unwrap(),
        );

        // Fill the memory with ones.
        let ones = vec![1u8; 2 * page_size];
        mem.write(&ones[..], GuestAddress(0)).unwrap();

        // Remove the first page.
        mem.discard_range(GuestAddress(0), page_size).unwrap();

        // Check that the first page is zeroed.
        let mut actual_page = vec![0u8; page_size];
        mem.read(actual_page.as_mut_slice(), GuestAddress(0))
            .unwrap();
        assert_eq!(vec![0u8; page_size], actual_page);
        // Check that the second page still contains ones.
        mem.read(actual_page.as_mut_slice(), GuestAddress(page_size as u64))
            .unwrap();
        assert_eq!(vec![1u8; page_size], actual_page);

        // Malformed range: the len is too big.
        assert_match!(
            mem.discard_range(GuestAddress(0), 0x10000).unwrap_err(),
            GuestMemoryError::InvalidGuestAddress(_)
        );

        // Region not mapped.
        assert_match!(
            mem.discard_range(GuestAddress(0x10000), 0x10).unwrap_err(),
            GuestMemoryError::InvalidGuestAddress(_)
        );

        // Unaligned address is rejected, so the file-backed branch never sees a failing mmap.
        assert_match!(
            mem.discard_range(GuestAddress(0x20), page_size)
                .unwrap_err(),
            GuestMemoryError::InvalidGuestAddress(_)
        );
    }

    #[test]
    fn test_discard_range_on_hugetlb_zeroes_partial_pages() {
        if free_hugepages_2m() < 2 {
            println!("Skipping: fewer than two free 2 MiB hugepages available");
            return;
        }
        let page_size = HugePageConfig::Hugetlbfs2M.page_size();
        let mem = into_region_ext(
            anonymous(
                &[(GuestAddress(0), 2 * page_size)],
                false,
                HugePageConfig::Hugetlbfs2M,
            )
            .unwrap(),
        );
        mem.write(&vec![1; 2 * page_size], GuestAddress(0)).unwrap();

        mem.discard_range(GuestAddress(0), host_page_size())
            .unwrap();
        mem.discard_range(GuestAddress(host_page_size() as u64), page_size)
            .unwrap();
        assert_match!(
            mem.discard_range(GuestAddress(0x20), host_page_size())
                .unwrap_err(),
            GuestMemoryError::InvalidGuestAddress(_)
        );

        let discarded_len = page_size + host_page_size();
        let mut actual = vec![0; 2 * page_size];
        mem.read(&mut actual, GuestAddress(0)).unwrap();
        let expected = [
            vec![0; discarded_len],
            vec![1; 2 * page_size - discarded_len],
        ]
        .concat();
        assert_eq!(actual, expected);
    }

    #[test]
    fn test_discard_range_on_hugetlb_skips_unplugged_slots() {
        if free_hugepages_2m() < 2 {
            println!("Skipping: fewer than two free 2 MiB hugepages available");
            return;
        }
        let page_size = HugePageConfig::Hugetlbfs2M.page_size();
        let mmap_region = anonymous(
            &[(GuestAddress(0), 2 * page_size)],
            false,
            HugePageConfig::Hugetlbfs2M,
        )
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
        let region = GuestRegionMmapExt::hotpluggable_from_mmap_region(mmap_region, 0, page_size);
        region.plugged.lock().unwrap().set(0, true);
        region.mem_slot(1).protect(true).unwrap();
        region
            .write_slice(&vec![1; page_size], MemoryRegionAddress(0))
            .unwrap();

        region
            .discard_range(MemoryRegionAddress(host_page_size() as u64), page_size)
            .unwrap();

        let mut actual = vec![0; page_size];
        region
            .read_slice(&mut actual, MemoryRegionAddress(0))
            .unwrap();
        let expected = [
            vec![1; host_page_size()],
            vec![0; page_size - host_page_size()],
        ]
        .concat();
        assert_eq!(actual, expected);
    }

    #[test]
    fn test_discard_range_on_memfd() {
        for huge_pages in [HugePageConfig::None, HugePageConfig::Transparent] {
            check_discard_range_on_memfd(huge_pages);
        }
    }

    #[test]
    fn test_discard_range_on_hugetlb_memfd() {
        if free_hugepages_2m() < 3 {
            println!("Skipping: fewer than three free 2 MiB hugepages available");
            return;
        }
        check_discard_range_on_memfd(HugePageConfig::Hugetlbfs2M);
    }

    fn check_discard_range_on_memfd(huge_pages: HugePageConfig) {
        use std::os::unix::fs::FileExt;

        let page_size = huge_pages.page_size();

        // Keep guest addresses distinct from file offsets to exercise offset translation.
        let second_region = GuestAddress((4 * page_size) as u64);
        let discard_addr = second_region.unchecked_add(page_size as u64);
        let regions = [(GuestAddress(0), page_size), (second_region, 2 * page_size)];

        let mem = into_region_ext(
            MemfdBacking::new(3 * page_size as u64, huge_pages)
                .unwrap()
                .allocate(&regions, false, huge_pages)
                .unwrap(),
        );
        mem.write(&vec![1; page_size], GuestAddress(0)).unwrap();
        mem.write(&vec![2; 2 * page_size], second_region).unwrap();

        let region = mem.find_region(second_region).unwrap();
        let file_offset = region.file_offset().unwrap();
        assert_eq!(file_offset.start(), page_size as u64);

        let backing_file = file_offset.file();
        let allocated_before = backing_file.metadata().unwrap().blocks() * 512;
        assert_eq!(allocated_before, (3 * page_size) as u64);

        for (addr, len) in [
            (discard_addr.unchecked_add(1), page_size),
            (discard_addr, page_size - 1),
            (discard_addr.unchecked_add(page_size as u64), page_size),
        ] {
            assert_match!(
                mem.discard_range(addr, len).unwrap_err(),
                GuestMemoryError::InvalidGuestAddress(_)
            );
        }
        assert_eq!(
            backing_file.metadata().unwrap().blocks() * 512,
            allocated_before
        );

        mem.discard_range(discard_addr, page_size).unwrap();
        mem.discard_range(discard_addr, page_size).unwrap();

        // Reading the discarded page can allocate backing again.
        let metadata = backing_file.metadata().unwrap();
        assert_eq!(metadata.blocks() * 512, allocated_before - page_size as u64);
        assert_eq!(metadata.len(), (3 * page_size) as u64);

        let mut page = vec![0; page_size];
        mem.read(&mut page, GuestAddress(0)).unwrap();
        assert_eq!(page, vec![1; page_size]);
        mem.read(&mut page, second_region).unwrap();
        assert_eq!(page, vec![2; page_size]);
        mem.read(&mut page, discard_addr).unwrap();
        assert_eq!(page, vec![0; page_size]);

        mem.write(&vec![3; page_size], discard_addr).unwrap();
        backing_file
            .read_exact_at(&mut page, (2 * page_size) as u64)
            .unwrap();
        assert_eq!(page, vec![3; page_size]);

        if huge_pages == HugePageConfig::Hugetlbfs2M {
            let partial_len = page_size + host_page_size();
            mem.discard_range(second_region, partial_len).unwrap();
            assert_eq!(
                backing_file.metadata().unwrap().blocks() * 512,
                allocated_before - page_size as u64
            );

            let mut pages = vec![0; 2 * page_size];
            mem.read(&mut pages, second_region).unwrap();
            let expected = [vec![0; partial_len], vec![3; 2 * page_size - partial_len]].concat();
            assert_eq!(pages, expected);
        }
    }

    /// Verifies that `slots_intersecting_range` returns the correct slots for
    /// ranges at slot boundaries, interior to a slot, and spanning two slots.
    #[test]
    fn test_slots_intersecting_range() {
        let page_size = host_page_size();
        let slot_size = 64 * page_size;
        let region_size = 2 * slot_size;
        let base = GuestAddress(0);
        let slot1_base = base.unchecked_add(slot_size as u64);

        let mmap_region = anonymous(&[(base, region_size)], false, HugePageConfig::None)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();

        let region = GuestRegionMmapExt::hotpluggable_from_mmap_region(mmap_region, 0, slot_size);
        assert_eq!(region.slot_cnt(), 2);

        // (range_offset_in_pages, range_len_in_pages, expected_slot_addrs)
        let cases: &[(usize, usize, &[GuestAddress])] = &[
            // At slot 0 boundary
            (0, 1, &[base]),
            // Interior to slot 0
            (1, 1, &[base]),
            // Interior to slot 1
            (65, 1, &[slot1_base]),
            // Spanning slot 0 and slot 1
            (63, 2, &[base, slot1_base]),
            // Entire region
            (0, 128, &[base, slot1_base]),
            // Outside the region
            (128, 1, &[]),
            // Zero-length range
            (0, 0, &[]),
        ];

        for &(offset_pages, len_pages, expected) in cases {
            let from = base.unchecked_add((offset_pages * page_size) as u64);
            let len = len_pages * page_size;
            let found: Vec<_> = region.slots_intersecting_range(from, len).collect();
            let addrs: Vec<_> = found.iter().map(|(s, _)| s.guest_addr).collect();
            assert_eq!(
                addrs, expected,
                "offset={offset_pages} pages, len={len_pages} pages"
            );
        }
    }

    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    mod prop_tests {
        use std::io::{Read, Seek, SeekFrom};
        use std::os::unix::fs::MetadataExt;

        use proptest::prelude::*;
        use vmm_sys_util::tempfile::TempFile;

        use super::*;

        /// Naive dump_dirty over a full GuestMemoryMmap: iterates all
        /// regions/slots, seeks over unplugged slots, and for plugged slots
        /// writes the pages set in their region's bitmap one at a time. Returns the number of
        /// dirty pages written.
        fn dump_dirty_oracle(
            mem: &GuestMemoryMmap,
            writer: &mut File,
            dirty_bitmap: &DirtyBitmap,
        ) -> usize {
            let page_size = host_page_size();
            let mut dirty_count = 0;
            for (region, region_bitmap) in mem.iter().zip(dirty_bitmap) {
                let slot_pages = region.slot_size / page_size;
                for (slot_idx, (slot, plugged)) in region.slots().enumerate() {
                    if !plugged {
                        writer
                            .seek(SeekFrom::Current(slot.slice.len() as i64))
                            .unwrap();
                        continue;
                    }

                    for page_index in 0..slot_pages {
                        let bit = slot_idx * slot_pages + page_index;
                        let page_offset = page_index * page_size;
                        if ((region_bitmap[bit / 64] >> (bit % 64)) & 1) != 0 {
                            let slice = &slot.slice.subslice(page_offset, page_size).unwrap();
                            writer.write_all_volatile(slice).unwrap();
                            dirty_count += 1;
                        } else {
                            writer.seek(SeekFrom::Current(page_size as i64)).unwrap();
                        }
                    }
                }
            }
            dirty_count
        }

        /// Generate a KVM dirty bitmap for a slot of `num_pages` pages.
        fn kvm_bitmap_for(num_pages: usize) -> impl Strategy<Value = Vec<u64>> {
            let num_u64s = num_pages.div_ceil(64);
            let last_chunk_valid_bits = num_pages % 64;

            proptest::collection::vec(any::<u64>(), num_u64s).prop_map(move |mut bm| {
                if last_chunk_valid_bits > 0 {
                    let last = bm.len() - 1;
                    bm[last] &= (1u64 << last_chunk_valid_bits) - 1;
                }
                bm
            })
        }

        /// A region descriptor produced by the strategy.
        #[derive(Debug, Clone)]
        struct RegionSpec {
            /// gap (in pages) from the previous region.
            gap_pages: usize,
            /// type of the region
            region_type: GuestRegionType,
            /// size (in pages) of the KVM slots in the region
            pages_per_slot: usize,
            /// array indicating whether each slot is plugged or not
            plugged: Vec<bool>,
            /// mock KVM dirty bitmaps
            /// There is one per slot and each bit of the u64 is a single page
            kvm_bitmaps: Vec<Vec<u64>>,
            /// pages to be accessed by Firecracker during the test.
            /// One bitmap per slot, where each bool is one page
            fc_dirty_pages: Vec<Vec<bool>>,
        }

        /// Strategy for a single region: Dram (1 plugged slot) or
        /// Hotpluggable (1-4 slots, each independently plugged/unplugged). Hotpluggable slots
        /// are a multiple of 64 host pages, so here they are a whole number of bitmap words.
        fn region_spec() -> impl Strategy<Value = RegionSpec> {
            prop_oneof![
                // Dram: 1 slot, always plugged
                (0usize..=8, 1usize..=128).prop_flat_map(|(gap_pages, pages_per_slot)| {
                    (
                        kvm_bitmap_for(pages_per_slot),
                        proptest::collection::vec(any::<bool>(), pages_per_slot),
                    )
                        .prop_map(move |(bm, fc)| RegionSpec {
                            gap_pages,
                            region_type: GuestRegionType::Dram,
                            pages_per_slot,
                            plugged: vec![true],
                            kvm_bitmaps: vec![bm],
                            fc_dirty_pages: vec![fc],
                        })
                }),
                // Hotpluggable: 1-4 slots, each plugged or not
                (0usize..=8, 1usize..=2, 1usize..=4).prop_flat_map(
                    |(gap_pages, words_per_slot, num_slots)| {
                        let pages_per_slot = words_per_slot * 64;
                        (
                            proptest::collection::vec(any::<bool>(), num_slots),
                            proptest::collection::vec(kvm_bitmap_for(pages_per_slot), num_slots),
                            proptest::collection::vec(
                                proptest::collection::vec(any::<bool>(), pages_per_slot),
                                num_slots,
                            ),
                        )
                            .prop_map(
                                move |(plugged, kvm_bitmaps, fc_dirty_pages)| RegionSpec {
                                    gap_pages,
                                    region_type: GuestRegionType::Hotpluggable,
                                    pages_per_slot,
                                    plugged,
                                    kvm_bitmaps,
                                    fc_dirty_pages,
                                },
                            )
                    },
                ),
            ]
        }

        /// Build a GuestMemoryMmap and the KVM dirty log of each plugged slot from region specs.
        fn build_memory(specs: &[RegionSpec]) -> (GuestMemoryMmap, HashMap<u32, Vec<u64>>, usize) {
            let page_size = host_page_size();
            let mut slot_from = 0u32;
            let mut regions = Vec::new();
            let mut kvm_bitmap = HashMap::new();
            let mut total_size = 0usize;
            let mut next_addr = 0u64;

            for spec in specs {
                next_addr += (spec.gap_pages * page_size) as u64;
                let num_slots = spec.plugged.len();
                let region_size = num_slots * spec.pages_per_slot * page_size;

                let mmap_regions = anonymous(
                    &[(GuestAddress(next_addr), region_size)],
                    true,
                    HugePageConfig::None,
                )
                .unwrap();

                let state = GuestMemoryRegionState {
                    base_address: next_addr,
                    size: region_size,
                    region_type: spec.region_type,
                    plugged: spec.plugged.clone(),
                };

                let region = GuestRegionMmapExt::from_state(
                    mmap_regions.into_iter().next().unwrap(),
                    &state,
                    slot_from,
                )
                .unwrap();

                // KVM only logs plugged slots.
                for (i, bm) in spec.kvm_bitmaps.iter().enumerate() {
                    if spec.plugged[i] {
                        kvm_bitmap.insert(slot_from + i as u32, bm.clone());
                    }
                }

                regions.push(region);
                slot_from += num_slots as u32;
                total_size += region_size;
                next_addr += region_size as u64;
            }

            (
                GuestMemoryMmap::from_regions(regions).unwrap(),
                kvm_bitmap,
                total_size,
            )
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(4096))]

            #[test]
            fn dump_dirty_correctness(
                region_specs in proptest::collection::vec(region_spec(), 1..=3),
            ) {
                let page_size = host_page_size();
                let (guest_memory, kvm_bitmap, total_size) =
                    build_memory(&region_specs);

                // Fill backing memory with non-zero data via raw pointer so
                // that KVM-only-dirty pages carry distinguishable content
                // without triggering the firecracker bitmap.
                for region in guest_memory.iter() {
                    let ptr = region
                        .get_host_address(MemoryRegionAddress(0))
                        .unwrap();
                    // SAFETY: ptr is valid for region.len() bytes.
                    unsafe { std::ptr::write_bytes(ptr, 0xAB, u64_to_usize(region.len())) };
                }

                // Dirty selected pages in the firecracker bitmap.
                for (region, spec) in guest_memory.iter().zip(region_specs.iter()) {
                    for (slot_idx, (slot, plugged)) in region.slots().enumerate() {
                        if !plugged {
                            continue;
                        }
                        for (page, dirty) in spec.fc_dirty_pages[slot_idx].iter().enumerate() {
                            if *dirty {
                                let addr = slot.guest_addr.0 + (page * page_size) as u64;
                                guest_memory.write(&[0xCD], GuestAddress(addr)).unwrap();
                            }
                        }
                    }
                }

                let mut dirty_bitmap = guest_memory.take_dirty();
                guest_memory
                    .merge_slot_kvm_dirty_logs(&mut dirty_bitmap, |slot| {
                        Ok::<_, ()>(kvm_bitmap[&slot.slot].clone())
                    })
                    .unwrap();

                let mut oracle_file = TempFile::new().unwrap().into_file();
                oracle_file.set_len(total_size as u64).unwrap();
                let dirty_count = dump_dirty_oracle(&guest_memory, &mut oracle_file, &dirty_bitmap);
                let expected_blocks = (dirty_count * page_size) as u64 / 512;
                let oracle_pos = oracle_file.stream_position().unwrap();

                // sanity check the oracle implementation
                prop_assert_eq!(oracle_pos, total_size as u64);
                prop_assert_eq!(oracle_file.metadata().unwrap().blocks(), expected_blocks);

                // Run the optimized implementation.
                let mut opt_file = TempFile::new().unwrap().into_file();
                opt_file.set_len(total_size as u64).unwrap();
                guest_memory
                    .dump_dirty(&mut opt_file, &dirty_bitmap)
                    .unwrap();
                let opt_pos = opt_file.stream_position().unwrap();

                // check the writer actually moved the cursor to the end and wrote all dirty blocks
                prop_assert_eq!(opt_pos, total_size as u64);
                prop_assert_eq!(opt_file.metadata().unwrap().blocks(), expected_blocks);

                // Read back and compare file contents.
                opt_file.seek(SeekFrom::Start(0)).unwrap();
                oracle_file.seek(SeekFrom::Start(0)).unwrap();
                let mut opt_buf = vec![0u8; total_size];
                let mut oracle_buf = vec![0u8; total_size];
                opt_file.read_exact(&mut opt_buf).unwrap();
                oracle_file.read_exact(&mut oracle_buf).unwrap();
                prop_assert_eq!(&opt_buf, &oracle_buf);
            }

            #[test]
            fn take_dirty_correctness(
                region_specs in proptest::collection::vec(region_spec(), 1..=3),
            ) {
                let page_size = host_page_size();
                let (guest_memory, kvm_bitmap, _) = build_memory(&region_specs);

                // Mark pages in the firecracker bitmap, in unplugged slots too.
                for (region, spec) in guest_memory.iter().zip(region_specs.iter()) {
                    for (slot_idx, (slot, _)) in region.slots().enumerate() {
                        for (page, dirty) in spec.fc_dirty_pages[slot_idx].iter().enumerate() {
                            if *dirty {
                                let addr = slot.guest_addr.0 + (page * page_size) as u64;
                                guest_memory.mark_dirty(GuestAddress(addr), 1);
                            }
                        }
                    }
                }

                let mut dirty_bitmap = guest_memory.take_dirty();
                guest_memory
                    .merge_slot_kvm_dirty_logs(&mut dirty_bitmap, |slot| {
                        Ok::<_, ()>(kvm_bitmap[&slot.slot].clone())
                    })
                    .unwrap();

                // Every region holds its plugged slots' KVM bits OR its firecracker bits, and
                // nothing past its last page; the firecracker bitmap is clear.
                prop_assert_eq!(dirty_bitmap.len(), region_specs.len());
                for ((region, spec), taken) in
                    guest_memory.iter().zip(region_specs.iter()).zip(&dirty_bitmap)
                {
                    let num_pages = region.size() / page_size;
                    prop_assert_eq!(taken.len(), num_pages.div_ceil(64));
                    for bit in 0..taken.len() * 64 {
                        let (slot_idx, page) = (bit / spec.pages_per_slot, bit % spec.pages_per_slot);
                        let in_region = bit < num_pages;
                        let kvm_dirty = in_region
                            && spec.plugged[slot_idx]
                            && ((spec.kvm_bitmaps[slot_idx][page / 64] >> (page % 64)) & 1) == 1;
                        let fc_dirty = in_region && spec.fc_dirty_pages[slot_idx][page];
                        let is_taken = ((taken[bit / 64] >> (bit % 64)) & 1) == 1;
                        prop_assert_eq!(is_taken, kvm_dirty || fc_dirty, "mismatch at bit {}", bit);
                    }
                    for (slot, _) in region.slots() {
                        for page in 0..slot.slice.len() / page_size {
                            prop_assert!(!slot.slice.bitmap().dirty_at(page * page_size));
                        }
                    }
                }
            }

            #[test]
            fn store_dirty_bitmap_correctness(
                region_specs in proptest::collection::vec(region_spec(), 1..=3),
            ) {
                let page_size = host_page_size();
                let (guest_memory, _, _) = build_memory(&region_specs);

                // Every other region gets an empty bitmap. Hotpluggable slots are whole words, so a
                // region's bitmap is its slots' bitmaps one after another, unplugged ones included.
                let dirty_bitmap: DirtyBitmap = region_specs
                    .iter()
                    .enumerate()
                    .map(|(i, spec)| match i % 2 {
                        0 => spec.kvm_bitmaps.concat(),
                        _ => Vec::new(),
                    })
                    .collect();

                guest_memory.store_dirty_bitmap(&dirty_bitmap);

                // The firecracker bitmap starts clean, so it must now match `dirty_bitmap` exactly.
                for (region, region_bitmap) in guest_memory.iter().zip(&dirty_bitmap) {
                    let slot_pages = region.slot_size / page_size;
                    for (slot_idx, (slot, _)) in region.slots().enumerate() {
                        let fc = slot.slice.bitmap();
                        for page in 0..slot_pages {
                            let bit = slot_idx * slot_pages + page;
                            let stored = region_bitmap
                                .get(bit / 64)
                                .is_some_and(|word| ((word >> (bit % 64)) & 1) == 1);
                            prop_assert_eq!(
                                fc.dirty_at(page * page_size), stored, "mismatch at page {}", page
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn test_check_range_plugged() {
        let region_size = 0x4000usize; // 4 slots of 0x1000
        let regions = anonymous(
            &[(GuestAddress(0x10_0000), region_size)],
            false,
            HugePageConfig::None,
        )
        .unwrap();
        let region = regions.into_iter().next().unwrap();

        let state = GuestMemoryRegionState {
            base_address: 0x10_0000,
            size: region_size,
            region_type: GuestRegionType::Hotpluggable,
            plugged: vec![true, true, false, true],
        };

        let ext = GuestRegionMmapExt::from_state(region, &state, 0).unwrap();

        // Slot 0 (offset 0..0x1000): plugged
        ext.check_range_plugged(MemoryRegionAddress(0), 0x100)
            .unwrap();
        // Slot 1 (offset 0x1000..0x2000): plugged
        ext.check_range_plugged(MemoryRegionAddress(0x1000), 0x100)
            .unwrap();
        // Slot 2 (offset 0x2000..0x3000): unplugged
        assert!(
            ext.check_range_plugged(MemoryRegionAddress(0x2000), 0x100)
                .is_err()
        );
        // Spanning slots 1-2: fails because slot 2 is unplugged
        assert!(
            ext.check_range_plugged(MemoryRegionAddress(0x1800), 0x1000)
                .is_err()
        );
        // Spanning slots 0-1: both plugged
        ext.check_range_plugged(MemoryRegionAddress(0x800), 0x1000)
            .unwrap();
        // Slot 3 (offset 0x3000..0x4000): plugged
        ext.check_range_plugged(MemoryRegionAddress(0x3000), 0x100)
            .unwrap();
        // Zero length: always ok
        ext.check_range_plugged(MemoryRegionAddress(0x2000), 0)
            .unwrap();
    }

    /// Returns the (start, end) of the VMA containing `addr` in `/proc/self/maps`, if any.
    fn find_vma_containing(addr: usize) -> Option<(usize, usize)> {
        use std::io::BufRead;
        let maps = std::fs::File::open("/proc/self/maps").unwrap();
        for line in std::io::BufReader::new(maps).lines() {
            let line = line.unwrap();
            let range = line.split_whitespace().next().unwrap_or("");
            let mut parts = range.split('-');
            let start = usize::from_str_radix(parts.next().unwrap_or("0"), 16).unwrap_or(0);
            let end = usize::from_str_radix(parts.next().unwrap_or("0"), 16).unwrap_or(0);
            if addr >= start && addr < end {
                return Some((start, end));
            }
        }
        None
    }

    #[test]
    fn test_guest_region_errors_when_empty_size() {
        assert!(matches!(
            RawGuestRegionMmap::allocate_protected(0, 0),
            Err(MemoryError::ZeroSize)
        ));
    }

    #[test]
    fn test_extract_huge_tlb_mmap_flags() {
        let cases = [
            (0, 0),
            (
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                0,
            ),
            (libc::MAP_HUGETLB, libc::MAP_HUGETLB),
            (
                libc::MAP_PRIVATE
                    | libc::MAP_ANONYMOUS
                    | libc::MAP_NORESERVE
                    | libc::MAP_HUGETLB
                    | libc::MAP_HUGE_2MB,
                libc::MAP_HUGETLB | libc::MAP_HUGE_2MB,
            ),
            (
                libc::MAP_SHARED | libc::MAP_HUGETLB | libc::MAP_HUGE_1GB,
                libc::MAP_HUGETLB | libc::MAP_HUGE_1GB,
            ),
        ];

        for (input, expected) in cases {
            assert_eq!(
                RawGuestRegionMmap::extract_huge_tlb_mmap_flags(input),
                expected,
                "input={input:#x}"
            );
        }
    }

    /// Returns the number of free 2 MiB hugepages on the system.
    fn free_hugepages_2m() -> usize {
        let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        meminfo
            .lines()
            .find(|line| line.starts_with("HugePages_Free:"))
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0)
    }

    #[test]
    fn test_guest_region_alignment_and_size_normal() {
        // Note: this covers both the huge_pages = None and THP cases. That's because both allocate
        // the underlying memory using the host page size (e.g. 4KiB).
        test_guest_region_alignment_and_size(host_page_size(), 0);
    }

    #[test]
    fn test_guest_region_alignment_and_size_huge() {
        if free_hugepages_2m() == 0 {
            println!("Skipping: no free 2 MiB hugepages available");
            return;
        }
        test_guest_region_alignment_and_size(
            mib_to_bytes(2),
            libc::MAP_HUGETLB | libc::MAP_HUGE_2MB,
        );
    }

    fn test_guest_region_alignment_and_size(page_size: usize, mmap_hugetlb_flags: libc::c_int) {
        let expected_alignment = GUEST_MEMORY_ALIGNMENT;

        // Base sizes: powers of two from 1 KiB to 16 MiB.
        let base_sizes: Vec<usize> = (10..=24).map(|shift| 1usize << shift).collect();

        // Offsets to apply to each base size.
        // The idea is to test memory allocation for sizes that aren't necessarily page multiples.
        let offsets: &[isize] = &[-1, 0, 1, 1023, 1024, 1025];

        for base in base_sizes {
            for offset in offsets {
                let size = base.checked_add_signed(*offset).unwrap();

                let region =
                    RawGuestRegionMmap::allocate_protected(size, mmap_hugetlb_flags).unwrap();
                let addr = region.mmap_address as usize;

                // Returned address is 2MB-aligned.
                assert_eq!(
                    addr % expected_alignment,
                    0,
                    "Address not 2MB-aligned for base={base:#x} offset={offset}"
                );

                // Returned size is the requested size rounded up to page alignment.
                assert!(
                    region.mmap_size >= size && region.mmap_size < size + page_size,
                    "mmap_size {mmap_size} unexpected for size={size} (base={base:#x} \
                     offset={offset})",
                    mmap_size = region.mmap_size
                );
                assert_eq!(
                    region.mmap_size % page_size,
                    0,
                    "mmap_size not page-aligned for base={base:#x} offset={offset}"
                );

                // Verify the VMA spans exactly the page-aligned size (head/tail unmapped).
                let (vma_start, vma_end) = find_vma_containing(addr).unwrap_or_else(|| {
                    panic!(
                        "Aligned region not in /proc/self/maps for base={base:#x} offset={offset}"
                    )
                });
                let vma_size = vma_end - vma_start;
                // Note: the kernel might merge our VMA with a neighbor, we can only check that our
                // region is contained within the (larger) merged VMA.
                assert!(
                    vma_start <= addr,
                    "VMA start mismatch for base={base:#x} offset={offset}"
                );
                assert!(
                    vma_size >= region.mmap_size,
                    "VMA size mismatch for base={base:#x} offset={offset}"
                );
            }
        }
    }

    #[test]
    fn test_guest_region_drop_reclaims_memory() {
        let size = mib_to_bytes(4);
        let region = RawGuestRegionMmap::allocate_protected(size, 0).unwrap();
        let addr = region.mmap_address as usize;

        // The region should be mapped before drop.
        assert!(find_vma_containing(addr).is_some());

        // Drop the region.
        drop(region);

        // After drop, the memory should no longer be mapped.
        assert!(
            find_vma_containing(addr).is_none(),
            "Memory was not reclaimed after drop"
        );
    }

    #[test]
    fn test_coalesce_dirty_extents() {
        // Empty bitmap yields no extents.
        assert_eq!(coalesce_dirty_extents(&[0, 0], 128), Vec::new());

        // Single bit at page 0 and page 63.
        assert_eq!(
            coalesce_dirty_extents(&[(1u64 << 0) | (1u64 << 63)], 64),
            vec![(0, 1), (63, 1)]
        );

        // Adjacent run crossing 64-bit word boundary (pages 62..67) + isolated page 130.
        let w0 = (1u64 << 62) | (1u64 << 63);
        let w1 = 0b111u64;
        let w2 = 1u64 << 2;
        assert_eq!(
            coalesce_dirty_extents(&[w0, w1, w2], 140),
            vec![(62, 5), (130, 1)]
        );

        // Full consecutive 64-bit words merge into a single extent.
        assert_eq!(
            coalesce_dirty_extents(&[u64::MAX, u64::MAX, 0b11u64], 130),
            vec![(0, 130)]
        );

        // Trailing bits beyond `num_pages` are masked off.
        assert_eq!(
            coalesce_dirty_extents(&[u64::MAX, u64::MAX], 70),
            vec![(0, 70)]
        );

        // Sparse alternating pages across 600 pages -> 300 extents (> MADV_EXTENT_THRESHOLD).
        let alternating = 0x5555_5555_5555_5555u64;
        let bitmap = vec![alternating; 10];
        let extents = coalesce_dirty_extents(&bitmap, 600);
        assert_eq!(extents.len(), 300);
        assert_eq!(extents[0], (0, 1));
        assert_eq!(extents[299], (598, 1));
    }

    #[test]
    fn test_revert_dirty_pages_file_backed_and_fallback() {
        let page_size = host_page_size();
        // 1024 pages (4 MiB) so we can exercise both <=256 extents and >256 fallback.
        let num_pages = 1024usize;
        let total_size = num_pages * page_size;
        let mut file = TempFile::new().unwrap().into_file();
        file.set_len(total_size as u64).unwrap();
        file.write_all(&vec![0x5au8; total_size]).unwrap();

        let regions = vec![(GuestAddress(0), total_size)];
        let anon_mem = into_region_ext(anonymous(&regions, true, HugePageConfig::None).unwrap());
        assert!(!anon_mem.is_rollback_eligible());

        let no_dirty_file = file.try_clone().unwrap();
        let no_dirty_mem = into_region_ext(
            snapshot_file(no_dirty_file, &regions, false, HugePageConfig::None).unwrap(),
        );
        assert!(!no_dirty_mem.is_rollback_eligible());

        let mem =
            into_region_ext(snapshot_file(file, &regions, true, HugePageConfig::None).unwrap());
        assert!(mem.is_rollback_eligible());

        // Case 1: coalesced per-extent path (3 extents: pages 0..3, 63..66, 200..201).
        for p in [0usize, 1, 2, 63, 64, 65, 200] {
            mem.write_slice(
                &vec![0xa5u8; page_size],
                GuestAddress((p * page_size) as u64),
            )
            .unwrap();
        }
        let mut bitmap = vec![vec![0u64; num_pages.div_ceil(64)]];
        for p in [0usize, 1, 2, 63, 64, 65, 200] {
            bitmap[0][p / 64] |= 1u64 << (p % 64);
        }
        let discarded = mem.revert_dirty_pages(&bitmap).unwrap();
        assert_eq!(discarded, 7);

        let mut page_buf = vec![0u8; page_size];
        for p in [0usize, 1, 2, 63, 64, 65, 200] {
            mem.read_slice(&mut page_buf, GuestAddress((p * page_size) as u64))
                .unwrap();
            assert!(page_buf.iter().all(|&b| b == 0x5a));
        }

        // Case 2: fragmented > MADV_EXTENT_THRESHOLD fallback path (300 alternating pages).
        let mut bitmap2 = vec![vec![0u64; num_pages.div_ceil(64)]];
        for i in 0..300 {
            let p = i * 2;
            mem.write_slice(
                &vec![0xefu8; page_size],
                GuestAddress((p * page_size) as u64),
            )
            .unwrap();
            bitmap2[0][p / 64] |= 1u64 << (p % 64);
        }
        let discarded2 = mem.revert_dirty_pages(&bitmap2).unwrap();
        assert_eq!(discarded2, 300);

        // Case 3: dirty set exceeding MEMCPY_BUDGET_PAGES (768 pages) exercises MADV_DONTNEED.
        let mut bitmap3 = vec![vec![0u64; num_pages.div_ceil(64)]];
        for p in 0..800 {
            mem.write_slice(
                &vec![0xc3u8; page_size],
                GuestAddress((p * page_size) as u64),
            )
            .unwrap();
            bitmap3[0][p / 64] |= 1u64 << (p % 64);
        }
        let discarded3 = mem.revert_dirty_pages(&bitmap3).unwrap();
        assert_eq!(discarded3, 800);
        for p in [0usize, 399, 799] {
            mem.read_slice(&mut page_buf, GuestAddress((p * page_size) as u64))
                .unwrap();
            assert!(page_buf.iter().all(|&b| b == 0x5a));
        }
    }

    #[test]
    fn test_revert_dirty_pages_sparse_zero_hole_fast_path_and_budget() {
        use std::io::{Seek, SeekFrom};

        let page_size = host_page_size();
        let pages_per_thp = GUEST_MEMORY_ALIGNMENT / page_size;
        // 8 MiB sparse snapshot:
        // - Chunk 0 (0..2 MiB): mixed non-zero data pages + sparse 4 KiB zero holes.
        // - Chunk 1 (2..4 MiB): pure 2 MiB sparse hole (becomes `anon_thp`).
        // - Chunk 2..4 (4..8 MiB): mixed data pages so we can also exceed MEMCPY_BUDGET_PAGES with
        //   small extents and exercise the smallest-first priority budget path.
        let total_size = 4 * GUEST_MEMORY_ALIGNMENT;
        let num_pages = total_size / page_size;
        let mut file = TempFile::new().unwrap().into_file();
        file.set_len(total_size as u64).unwrap();

        let data_pattern = vec![0x3cu8; page_size];
        // Write non-zero pages at page 0 and page 128 in chunk 0, leaving pages 1..128 and
        // 129..512 as sparse filesystem holes.
        for p in [0usize, 128] {
            file.seek(SeekFrom::Start((p * page_size) as u64)).unwrap();
            file.write_all(&data_pattern).unwrap();
        }
        // Write non-zero pages across chunks 2 and 3 (pages 1024..2048).
        file.seek(SeekFrom::Start((2 * pages_per_thp * page_size) as u64))
            .unwrap();
        file.write_all(&vec![0x7eu8; 2 * GUEST_MEMORY_ALIGNMENT])
            .unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();

        let regions = vec![(GuestAddress(0), total_size)];
        let mem =
            into_region_ext(snapshot_file(file, &regions, true, HugePageConfig::None).unwrap());
        assert!(mem.is_rollback_eligible());

        let region0 = mem.iter().next().unwrap();
        assert_eq!(region0.inner.anon_thp_chunks.len(), 4);
        assert!(!region0.inner.anon_thp_chunks[0]);
        assert!(region0.inner.anon_thp_chunks[1]);
        assert!(!region0.inner.anon_thp_chunks[2]);
        assert!(!region0.inner.anon_thp_chunks[3]);

        // Case 1: Mutate non-zero data pages, 4 KiB sparse hole pages inside chunk 0, and pages
        // inside the `anon_thp` chunk 1; verify exact byte-for-byte revert.
        let dirty_pages = [
            0usize,
            1,
            2,
            127,
            128,
            129,
            pages_per_thp,
            pages_per_thp + 5,
        ];
        let mut bitmap = vec![vec![0u64; num_pages.div_ceil(64)]];
        for p in dirty_pages {
            mem.write_slice(
                &vec![0xddu8; page_size],
                GuestAddress((p * page_size) as u64),
            )
            .unwrap();
            bitmap[0][p / 64] |= 1u64 << (p % 64);
        }
        let discarded = mem.revert_dirty_pages(&bitmap).unwrap();
        assert_eq!(discarded, dirty_pages.len() as u64);

        let mut page_buf = vec![0u8; page_size];
        for p in dirty_pages {
            mem.read_slice(&mut page_buf, GuestAddress((p * page_size) as u64))
                .unwrap();
            let expected = if p == 0 || p == 128 { 0x3cu8 } else { 0x00u8 };
            assert!(
                page_buf.iter().all(|&b| b == expected),
                "page {p} did not revert to {expected:#x}"
            );
        }

        // Case 2: Over-budget small extents (> 768 pages of <= 8-page extents across chunks 0, 2,
        // 3) — verify smallest-first budget prioritization and MADV_DONTNEED spillover both revert
        // every page cleanly to C0.
        let mut bitmap2 = vec![vec![0u64; num_pages.div_ceil(64)]];
        let mut expected_count = 0u64;
        // 1-page extents in chunk 0 (alternating sparse hole pages)
        for i in 0..60 {
            let p = 130 + i * 2;
            mem.write_slice(
                &vec![0xeeu8; page_size],
                GuestAddress((p * page_size) as u64),
            )
            .unwrap();
            bitmap2[0][p / 64] |= 1u64 << (p % 64);
            expected_count += 1;
        }
        // 8-page extents across chunks 2..4 (100 * 8 = 800 pages > 768 budget)
        for i in 0..100 {
            let base = 2 * pages_per_thp + i * 10;
            for off in 0..8 {
                let p = base + off;
                mem.write_slice(
                    &vec![0xbbu8; page_size],
                    GuestAddress((p * page_size) as u64),
                )
                .unwrap();
                bitmap2[0][p / 64] |= 1u64 << (p % 64);
                expected_count += 1;
            }
        }
        let discarded2 = mem.revert_dirty_pages(&bitmap2).unwrap();
        assert_eq!(discarded2, expected_count);

        for i in [0usize, 29, 59] {
            let p = 130 + i * 2;
            mem.read_slice(&mut page_buf, GuestAddress((p * page_size) as u64))
                .unwrap();
            assert!(
                page_buf.iter().all(|&b| b == 0x00),
                "hole page {p} not zero"
            );
        }
        for i in [0usize, 49, 99] {
            let p = 2 * pages_per_thp + i * 10 + 3;
            mem.read_slice(&mut page_buf, GuestAddress((p * page_size) as u64))
                .unwrap();
            assert!(
                page_buf.iter().all(|&b| b == 0x7e),
                "data page {p} not 0x7e"
            );
        }
    }

    #[test]
    fn test_revert_dirty_pages_odd_mib_trailing_chunk_coalesce() {
        use std::io::{Seek, SeekFrom};

        let page_size = host_page_size();
        let pages_per_thp = GUEST_MEMORY_ALIGNMENT / page_size;
        // 5 MiB region (2 full 2 MiB chunks + 1 MiB trailing partial chunk):
        // - Chunk 0 (0..2 MiB): pure 2 MiB sparse hole (becomes `anon_thp`).
        // - Chunk 1 (2..4 MiB) + trailing 1 MiB (4..5 MiB): file-backed data pages.
        let total_size = 5 * 1024 * 1024;
        let num_pages = total_size / page_size;
        let mut file = TempFile::new().unwrap().into_file();
        file.set_len(total_size as u64).unwrap();
        file.seek(SeekFrom::Start(GUEST_MEMORY_ALIGNMENT as u64))
            .unwrap();
        file.write_all(&vec![0x4au8; 3 * 1024 * 1024]).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();

        let regions = vec![(GuestAddress(0), total_size)];
        let mem =
            into_region_ext(snapshot_file(file, &regions, true, HugePageConfig::None).unwrap());
        let region0 = mem.iter().next().unwrap();
        assert_eq!(region0.inner.anon_thp_chunks.len(), 2);
        assert!(region0.inner.anon_thp_chunks[0]);
        assert!(!region0.inner.anon_thp_chunks[1]);

        // Dirty two large (> 8-page) file-backed extents separated by 2 pages across the
        // chunk 1 -> trailing chunk 2 (`chunk == anon_thp.len()`) boundary.
        let mut bitmap = vec![vec![0u64; num_pages.div_ceil(64)]];
        let ext1 = (2 * pages_per_thp - 12)..(2 * pages_per_thp - 1);
        let ext2 = (2 * pages_per_thp + 1)..(2 * pages_per_thp + 12);
        for p in ext1.clone().chain(ext2.clone()) {
            mem.write_slice(
                &vec![0xddu8; page_size],
                GuestAddress((p * page_size) as u64),
            )
            .unwrap();
            bitmap[0][p / 64] |= 1u64 << (p % 64);
        }
        let discarded = mem.revert_dirty_pages(&bitmap).unwrap();
        assert_eq!(discarded, (ext1.len() + ext2.len()) as u64);

        let mut page_buf = vec![0u8; page_size];
        for p in ext1.chain(ext2) {
            mem.read_slice(&mut page_buf, GuestAddress((p * page_size) as u64))
                .unwrap();
            assert!(
                page_buf.iter().all(|&b| b == 0x4a),
                "page {p} did not revert to 0x4a"
            );
        }
    }

    #[test]
    fn test_partition_copy_tasks_and_parallel_revert() {
        let page_size = host_page_size();
        // Empty and below-threshold tasks stay single-threaded on VMM.
        assert_eq!(
            partition_copy_tasks_for_workers(&[], 2, 4096 * page_size, page_size),
            (Vec::new(), (0, 0))
        );
        let small = [MemoryRevertCopyTask {
            src_ptr: std::ptr::null(),
            dst_ptr: std::ptr::dangling_mut(),
            len: 16 * page_size,
        }];
        assert_eq!(
            partition_copy_tasks_for_workers(&small, 2, 4096 * page_size, page_size),
            (Vec::new(), (0, 1))
        );

        // Above-threshold tasks partition 0..n into disjoint slices across workers + VMM.
        let tasks: Vec<MemoryRevertCopyTask> = (0..10)
            .map(|_| MemoryRevertCopyTask {
                src_ptr: std::ptr::null(),
                dst_ptr: std::ptr::dangling_mut(),
                len: 64 * page_size,
            })
            .collect();
        for workers in [1usize, 2, 4] {
            for madv_bytes in [0usize, 1024 * page_size, 10752 * page_size] {
                let (vcpu_ranges, (vmm_start, vmm_end)) =
                    partition_copy_tasks_for_workers(&tasks, workers, madv_bytes, page_size);
                assert!(!vcpu_ranges.is_empty());
                assert!(vcpu_ranges.len() <= workers);
                let mut cursor = 0usize;
                for (s, e) in vcpu_ranges {
                    assert_eq!(s, cursor);
                    assert!(s < e);
                    cursor = e;
                }
                assert_eq!(vmm_start, cursor);
                assert_eq!(vmm_end, tasks.len());
            }
        }

        // End-to-end parallel revert across 2 MiB file-backed region (> 128 pages).
        let num_pages = 512usize;
        let total_size = num_pages * page_size;
        let mut file = TempFile::new().unwrap().into_file();
        file.set_len(total_size as u64).unwrap();
        file.write_all(&vec![0x71u8; total_size]).unwrap();

        let regions = vec![(GuestAddress(0), total_size)];
        let mem =
            into_region_ext(snapshot_file(file, &regions, true, HugePageConfig::None).unwrap());
        let mut bitmap = vec![vec![0u64; num_pages.div_ceil(64)]];
        // Dirty 300 pages in 64-page / 100-page chunks so worker partitioning runs.
        for p in 0..300 {
            mem.write_slice(
                &vec![0x99u8; page_size],
                GuestAddress((p * page_size) as u64),
            )
            .unwrap();
            bitmap[0][p / 64] |= 1u64 << (p % 64);
        }

        let mut worker_dispatched = 0usize;
        let discarded = revert_dirty_pages_with_workers(&mem, &bitmap, 2, |batch, ranges, vmm| {
            worker_dispatched = ranges.len();
            std::thread::scope(|scope| {
                for &(start, end) in ranges {
                    let b = Arc::clone(batch);
                    scope.spawn(move || {
                        execute_revert_copy_tasks(&b.tasks[start..end]);
                    });
                }
                vmm()
            })
        })
        .unwrap();
        assert_eq!(discarded, 300);
        assert!(worker_dispatched >= 1);

        let mut page_buf = vec![0u8; page_size];
        for p in [0usize, 63, 150, 299] {
            mem.read_slice(&mut page_buf, GuestAddress((p * page_size) as u64))
                .unwrap();
            assert!(
                page_buf.iter().all(|&b| b == 0x71),
                "parallel-reverted page {p} mismatch"
            );
        }
    }

    #[test]
    fn prop_coalesce_dirty_extents_matches_naive_set_spec() {
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u64 = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        for case_idx in 0..400usize {
            let num_pages = match case_idx {
                0 => 0,
                1 => 1,
                2 => 63,
                3 => 64,
                4 => 65,
                _ => usize::try_from(next_u64() % 320).unwrap_or(0),
            };
            let words = num_pages.div_ceil(64) + usize::try_from(next_u64() % 3).unwrap_or(0);
            let mut bitmap = Vec::with_capacity(words);
            for w_idx in 0..words {
                let word = match case_idx % 5 {
                    0 => 0u64,
                    1 => u64::MAX,
                    2 => 0xAAAA_AAAA_AAAA_AAAAu64,
                    3 => next_u64() & next_u64(),
                    _ => next_u64(),
                };
                bitmap.push(if w_idx == words.saturating_sub(1) {
                    word | (1u64 << 63) // Include trailing high bit past `num_pages`
                } else {
                    word
                });
            }

            let extents = coalesce_dirty_extents(&bitmap, num_pages);

            let mut expanded = vec![false; num_pages];
            for (idx, &(start, len)) in extents.iter().enumerate() {
                assert!(len > 0, "case {case_idx}: empty extent at idx {idx}");
                assert!(
                    start + len <= num_pages,
                    "case {case_idx}: extent ({start}, {len}) exceeds num_pages={num_pages}"
                );
                if idx > 0 {
                    let (prev_start, prev_len) = extents[idx - 1];
                    assert!(
                        prev_start + prev_len < start,
                        "case {case_idx}: uncoalesced or overlapping extents ({prev_start},{prev_len}) and ({start},{len})"
                    );
                }
                for p in start..(start + len) {
                    expanded[p] = true;
                }
            }

            for (p, &got) in expanded.iter().enumerate() {
                let expected = bitmap
                    .get(p / 64)
                    .is_some_and(|&w| ((w >> (p % 64)) & 1) != 0);
                assert_eq!(got, expected, "case {case_idx}: page {p} mismatch");
            }
        }
    }
}

#[cfg(kani)]
mod verification {
    use std::num::NonZeroUsize;

    use super::*;

    fn is_set(bits: &[u64], bit: usize) -> bool {
        bits[bit / 64] & (1 << (bit % 64)) != 0
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn verify_set_bits() {
        const PAGES: usize = 128;
        let bitmap = AtomicBitmap::new(PAGES, NonZeroUsize::MIN);
        let len = kani::any_where(|len: &usize| (1..=PAGES).contains(len));
        // A bitmap never has bits past its last page. Where its bits are is arbitrary, but
        // at most two per word keep the proof small: `set_bits` sets each bit independently.
        let mut bits: [u64; 2] = kani::any();
        for (word, word_bits) in bits.iter_mut().enumerate() {
            let valid = len.saturating_sub(word * 64).min(64);
            *word_bits &= u64::MAX.checked_shr(64 - valid as u32).unwrap_or(0);
            kani::assume(word_bits.count_ones() <= 2);
        }
        // `set_bits` must also keep a page that was marked before it ran.
        let page = kani::any_where(|page: &usize| *page < PAGES);
        let marked: bool = kani::any();
        if marked {
            bitmap.set_bit(page);
        }

        set_bits(&bitmap, &bits[..len.div_ceil(64)]);

        let in_bits = page < len && is_set(&bits, page);
        assert_eq!(bitmap.is_bit_set(page), marked || in_bits);
        kani::cover!(page >= 64 && in_bits);
    }
}
