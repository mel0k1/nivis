//! Flake placement policy.
//!
//! A ray (kernel subsystem) can live in one of two positions:
//!
//! - [`Placement::InFrame`]: compiled into the kernel address space and
//!   called directly through a checked API of the frame;
//! - [`Placement::OffFrame`]: runs as a user-space process and talks to the
//!   frame over the syscall and IPC shim.
//!
//! Placement is decided per ray at build time. The same component code
//! serves both positions: a ray keeps one interface, only the transport of
//! the call changes. Defaults below are the current policy, not a law; see
//! `docs/ARCHITECTURE.md` for reasoning.

/// Where a ray lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    /// Compiled into the kernel address space.
    InFrame,
    /// Runs as a separate user-space process.
    OffFrame,
}

/// The six rays of the flake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ray {
    /// Physical and virtual memory management.
    Memory,
    /// Processes, threads, scheduling.
    Processes,
    /// Virtual file system and concrete file systems.
    Vfs,
    /// Network stack.
    Network,
    /// Device drivers.
    Drivers,
    /// The Linux compatibility surface.
    LinuxAbi,
}

/// Default placement of every ray; the build system may override it.
const DEFAULT_PLACEMENTS: [(Ray, Placement); 6] = [
    (Ray::Memory, Placement::InFrame),
    (Ray::Processes, Placement::InFrame),
    (Ray::Vfs, Placement::InFrame),
    (Ray::Network, Placement::OffFrame),
    (Ray::Drivers, Placement::InFrame),
    (Ray::LinuxAbi, Placement::InFrame),
];

impl Ray {
    /// Placement this ray starts with, unless the build overrides it.
    pub fn default_placement(self) -> Placement {
        DEFAULT_PLACEMENTS
            .iter()
            .find(|(ray, _)| *ray == self)
            .map(|(_, placement)| *placement)
            .expect("every ray must have a default placement")
    }
}

#[cfg(test)]
mod tests {
    use super::{Placement, Ray};

    const ALL_RAYS: [Ray; 6] = [
        Ray::Memory,
        Ray::Processes,
        Ray::Vfs,
        Ray::Network,
        Ray::Drivers,
        Ray::LinuxAbi,
    ];

    #[test]
    fn every_ray_has_a_default_placement() {
        for ray in ALL_RAYS {
            let _ = ray.default_placement();
        }
    }

    #[test]
    fn network_starts_off_frame() {
        assert_eq!(Ray::Network.default_placement(), Placement::OffFrame);
    }

    #[test]
    fn memory_is_crystallized() {
        assert_eq!(Ray::Memory.default_placement(), Placement::InFrame);
    }
}
