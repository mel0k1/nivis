#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    InFrame,
    OffFrame,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ray {
    Memory,
    Processes,
    Vfs,
    Network,
    Drivers,
    LinuxAbi,
}

const DEFAULT_PLACEMENTS: [(Ray, Placement); 6] = [
    (Ray::Memory, Placement::InFrame),
    (Ray::Processes, Placement::InFrame),
    (Ray::Vfs, Placement::InFrame),
    (Ray::Network, Placement::OffFrame),
    (Ray::Drivers, Placement::InFrame),
    (Ray::LinuxAbi, Placement::InFrame),
];

impl Ray {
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
