//! The allocator pieces the net ray's process heap rides: the slab
//! ray and the free-list heap engine, compiled from the same sources
//! the kernel builds. This file exists so the `#[path]` includes
//! resolve from a real directory - an inline module's virtual base
//! directory cannot climb out with `..`.

#[path = "../../nivis-core/src/mm/slab.rs"]
pub mod slab;

#[path = "../../nivis-core/src/mm/heap.rs"]
pub mod heap;
