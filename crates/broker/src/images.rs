//! The sandbox image allow-list (`deploy/scan/images.toml`, `docs/design/stage2.md` § 7.3).
//!
//! Every registry image is pinned by digest; the broker never creates a container from anything
//! else. The own indexer image is built locally with the backend, so it has no registry digest:
//! it is marked `local = true`, and the broker resolves its tag to the image id once at start
//! and uses that id (`sha256:...`) for the whole process lifetime.

use std::collections::BTreeMap;

use serde::Deserialize;

/// What an image is used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageRole {
    /// `css-indexer` (own image).
    Indexer,
    /// Node toolchain: `prepare_node`, `build_node`, `test_run_node`, custom commands, and the
    /// broker's helpers (volume size, test file, trivy metadata).
    Node,
    /// Go toolchain: `prepare_go`, `build_go`, `test_run_go`.
    Go,
    Semgrep,
    Gitleaks,
    Trivy,
    /// `gosec` (ADR 0040).
    Gosec,
    /// `osv-scanner` (ADR 0040): the scan step and the offline database update.
    OsvScanner,
}

impl ImageRole {
    pub const ALL: [ImageRole; 8] = [
        ImageRole::Indexer,
        ImageRole::Node,
        ImageRole::Go,
        ImageRole::Semgrep,
        ImageRole::Gitleaks,
        ImageRole::Trivy,
        ImageRole::Gosec,
        ImageRole::OsvScanner,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ImageRole::Indexer => "indexer",
            ImageRole::Node => "node",
            ImageRole::Go => "go",
            ImageRole::Semgrep => "semgrep",
            ImageRole::Gitleaks => "gitleaks",
            ImageRole::Trivy => "trivy",
            ImageRole::Gosec => "gosec",
            ImageRole::OsvScanner => "osv_scanner",
        }
    }
}

/// One entry of `images.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageEntry {
    /// `name:tag@sha256:<64 hex>` for registry images; `name:tag` for `local` images.
    #[serde(rename = "ref")]
    pub reference: String,
    /// Built with the backend, no registry digest.
    #[serde(default)]
    pub local: bool,
    /// When the pinned digest was published (ADR 0010 record; at least 7 days before pinning).
    #[serde(default)]
    pub published: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImagesFile {
    images: BTreeMap<ImageRole, ImageEntry>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ImagesError {
    #[error("images file: {0}")]
    Parse(String),
    #[error("image {0}: missing")]
    Missing(&'static str),
    #[error("image {role}: {reason}")]
    Invalid { role: &'static str, reason: String },
}

/// The validated allow-list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Images {
    entries: BTreeMap<ImageRole, ImageEntry>,
    /// Local images resolved to their image id (`sha256:...`).
    resolved: BTreeMap<ImageRole, String>,
}

/// `sha256:` followed by 64 lowercase hex digits.
pub fn is_digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'-' | b'_' | b'/' | b':')
        })
}

impl Images {
    pub fn parse(text: &str) -> Result<Self, ImagesError> {
        let file: ImagesFile =
            toml::from_str(text).map_err(|e| ImagesError::Parse(e.to_string()))?;
        for role in ImageRole::ALL {
            let e = file
                .images
                .get(&role)
                .ok_or(ImagesError::Missing(role.as_str()))?;
            let invalid = |reason: &str| ImagesError::Invalid {
                role: role.as_str(),
                reason: reason.into(),
            };
            if e.local {
                if role != ImageRole::Indexer {
                    return Err(invalid("only the indexer image may be local"));
                }
                if e.reference.contains('@') || !valid_name(&e.reference) {
                    return Err(invalid("a local image is name:tag"));
                }
            } else {
                let (name, digest) = e
                    .reference
                    .split_once('@')
                    .ok_or_else(|| invalid("not pinned by digest"))?;
                if !is_digest(digest) {
                    return Err(invalid("not pinned by a sha256 digest"));
                }
                if !valid_name(name) {
                    return Err(invalid("invalid image name"));
                }
            }
        }
        Ok(Self {
            entries: file.images,
            resolved: BTreeMap::new(),
        })
    }

    pub fn entry(&self, role: ImageRole) -> &ImageEntry {
        // `parse` guarantees every role.
        &self.entries[&role]
    }

    /// Records the image id of a local image (resolved at broker start).
    pub fn resolve_local(&mut self, role: ImageRole, id: &str) -> Result<(), ImagesError> {
        if !self.entry(role).local {
            return Err(ImagesError::Invalid {
                role: role.as_str(),
                reason: "not a local image".into(),
            });
        }
        if !is_digest(id) {
            return Err(ImagesError::Invalid {
                role: role.as_str(),
                reason: "image id is not a sha256 digest".into(),
            });
        }
        self.resolved.insert(role, id.to_owned());
        Ok(())
    }

    /// What goes into `Image` of a create request: the pinned reference, or the resolved id of
    /// a local image. `None` for a local image that was not resolved (the broker then refuses
    /// the step).
    pub fn create_ref(&self, role: ImageRole) -> Option<&str> {
        let e = self.entry(role);
        if e.local {
            self.resolved.get(&role).map(String::as_str)
        } else {
            Some(&e.reference)
        }
    }

    /// Every reference a create request may carry (for the invariant check).
    pub fn allowed_refs(&self) -> Vec<&str> {
        ImageRole::ALL
            .iter()
            .filter_map(|r| self.create_ref(*r))
            .collect()
    }

    pub fn roles(&self) -> impl Iterator<Item = (ImageRole, &ImageEntry)> {
        self.entries.iter().map(|(r, e)| (*r, e))
    }
}

#[cfg(test)]
pub(crate) fn test_images() -> Images {
    let mut i = Images::parse(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/scan/images.toml"
        ))
        .unwrap(),
    )
    .unwrap();
    i.resolve_local(ImageRole::Indexer, &format!("sha256:{}", "a".repeat(64)))
        .unwrap();
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

    fn file(indexer: &str, node: &str) -> String {
        format!(
            "[images.indexer]\n{indexer}\n[images.node]\n{node}\n\
             [images.go]\nref = \"golang:1@{D}\"\n[images.semgrep]\nref = \"semgrep/semgrep:1@{D}\"\n\
             [images.gitleaks]\nref = \"ghcr.io/gitleaks/gitleaks:v8@{D}\"\n\
             [images.trivy]\nref = \"ghcr.io/aquasecurity/trivy:0@{D}\"\n\
             [images.gosec]\nref = \"ghcr.io/securego/gosec:2@{D}\"\n\
             [images.osv_scanner]\nref = \"ghcr.io/google/osv-scanner:v2@{D}\"\n"
        )
    }

    #[test]
    fn the_shipped_allow_list_pins_every_registry_image_by_digest() {
        let i = test_images();
        for (role, e) in i.roles() {
            if role == ImageRole::Indexer {
                assert!(e.local);
            } else {
                assert!(!e.local, "{role:?}");
                assert!(e.reference.contains("@sha256:"), "{role:?}");
                assert!(e.published.is_some(), "{role:?} records its publish date");
            }
        }
        assert_eq!(i.allowed_refs().len(), ImageRole::ALL.len());
    }

    #[test]
    fn unpinned_or_unknown_images_are_refused() {
        let ok_indexer = "ref = \"code-security-scan/indexer:local\"\nlocal = true";
        assert!(Images::parse(&file(ok_indexer, &format!("ref = \"node:24@{D}\""))).is_ok());
        assert!(matches!(
            Images::parse(&file(ok_indexer, "ref = \"node:24\"")),
            Err(ImagesError::Invalid { role: "node", .. })
        ));
        assert!(matches!(
            Images::parse(&file(ok_indexer, "ref = \"node:24@sha256:abc\"")),
            Err(ImagesError::Invalid { role: "node", .. })
        ));
        assert!(matches!(
            Images::parse(&file(ok_indexer, "ref = \"node:24\"\nlocal = true")),
            Err(ImagesError::Invalid { role: "node", .. })
        ));
        assert!(matches!(
            Images::parse(&file(
                ok_indexer,
                &format!("ref = \"node:24@{D}\"\nprivileged = true")
            )),
            Err(ImagesError::Parse(_))
        ));
        let mut i = Images::parse(&file(ok_indexer, &format!("ref = \"node:24@{D}\""))).unwrap();
        assert_eq!(
            i.create_ref(ImageRole::Indexer),
            None,
            "unresolved local image"
        );
        assert!(i.resolve_local(ImageRole::Indexer, "latest").is_err());
        assert!(i.resolve_local(ImageRole::Node, D).is_err());
        i.resolve_local(ImageRole::Indexer, D).unwrap();
        assert_eq!(i.create_ref(ImageRole::Indexer), Some(D));
    }
}
