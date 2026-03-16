//! Microvm registry data models for OCI-compatible transport (skeleton).

pub struct Digest(pub String);

pub struct Manifest {
    pub digest: Digest,
}
