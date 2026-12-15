use orchard::circuit::ProvingKey;
use rand_core::{CryptoRng, Rng};

use crate::{Pczt, common::AnchorRequirement};

impl super::Prover {
    /// Creates the Orchard proof for this PCZT.
    ///
    /// `rng` provides the randomness for the proof.
    pub fn create_orchard_proof<R: Rng + CryptoRng>(
        self,
        rng: R,
        pk: &ProvingKey,
    ) -> Result<Self, OrchardError> {
        let Pczt {
            global,
            transparent,
            sapling,
            orchard,
            ironwood,
            issue,
        } = self.pczt;

        let bundle_version = crate::orchard::orchard_bundle_version(&global)
            .ok_or(OrchardError::UnsupportedConsensusBranchId)?;

        #[cfg(feature = "zsa")]
        let is_zsa = u32::from(
            zcash_protocol::consensus::BranchId::try_from(global.consensus_branch_id)
                .unwrap_or(zcash_protocol::consensus::BranchId::Nu5),
        ) == u32::from(zcash_protocol::consensus::BranchId::Zsa);

        let prove_vanilla = |orchard: crate::orchard::Bundle, rng: R| {
            let mut parsed = orchard
                .into_parsed_with_version(bundle_version, AnchorRequirement::Required)
                .map_err(OrchardError::Parser)?;
            parsed.create_proof(pk, rng).map_err(OrchardError::Prover)?;
            Ok::<_, OrchardError>(crate::orchard::Bundle::serialize_from(parsed))
        };

        #[cfg(feature = "zsa")]
        let orchard_raw = if is_zsa {
            let mut parsed = orchard
                .into_parsed_with_version_zsa(bundle_version, AnchorRequirement::Required)
                .map_err(OrchardError::Parser)?;
            parsed.create_proof(pk, rng).map_err(OrchardError::Prover)?;
            crate::orchard::Bundle::serialize_from(parsed)
        } else {
            prove_vanilla(orchard, rng)?
        };
        #[cfg(not(feature = "zsa"))]
        let orchard_raw = prove_vanilla(orchard, rng)?;

        Ok(Self {
            pczt: Pczt {
                global,
                transparent,
                sapling,
                orchard: orchard_raw,
                ironwood,
                issue,
            },
        })
    }

    /// Creates the Ironwood proof for this PCZT.
    ///
    /// `rng` provides the randomness for the proof.
    pub fn create_ironwood_proof<R: Rng + CryptoRng>(
        self,
        rng: R,
        pk: &ProvingKey,
    ) -> Result<Self, IronwoodError> {
        let Pczt {
            global,
            transparent,
            sapling,
            orchard,
            ironwood,
            issue,
        } = self.pczt;

        let mut parsed = ironwood
            .into_ironwood_parsed(AnchorRequirement::Required)
            .map_err(IronwoodError::Parser)?;

        parsed
            .create_proof(pk, rng)
            .map_err(IronwoodError::Prover)?;

        Ok(Self {
            pczt: Pczt {
                global,
                transparent,
                sapling,
                orchard,
                ironwood: crate::orchard::Bundle::serialize_from(parsed),
                issue,
            },
        })
    }
}

/// Errors that can occur while creating Orchard proofs for a PCZT.
#[derive(Debug)]
pub enum OrchardError {
    Parser(crate::orchard::ParseError),
    Prover(orchard::pczt::ProverError),
    /// The PCZT's consensus branch ID is unrecognized, or predates NU5 (under which
    /// the Orchard protocol is not supported).
    UnsupportedConsensusBranchId,
}

/// Errors that can occur while creating Ironwood proofs for a PCZT.
#[derive(Debug)]
pub enum IronwoodError {
    Parser(crate::orchard::ParseError),
    Prover(orchard::pczt::ProverError),
}

#[cfg(test)]
mod tests {
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    extern crate std;

    use std::sync::OnceLock;

    use zcash_protocol::consensus::BranchId;

    use super::{IronwoodError, OrchardError};
    use crate::{orchard::testing::dummy_action, roles::creator::Creator, roles::prover::Prover};

    static PROVING_KEY: OnceLock<orchard::circuit::ProvingKey> = OnceLock::new();

    fn proving_key() -> &'static orchard::circuit::ProvingKey {
        PROVING_KEY.get_or_init(|| {
            orchard::circuit::ProvingKey::build(
                orchard::circuit::OrchardCircuitVersion::FixedPostNu6_2,
            )
        })
    }

    #[test]
    fn create_orchard_proof_fails_when_anchor_absent() {
        let mut pczt = Creator::new(BranchId::Nu6_3.into(), 100, 133, None, None)
            .unwrap()
            .build()
            .unwrap();
        pczt.orchard.actions.push(dummy_action());

        assert!(matches!(
            Prover::new(pczt)
                .expect("valid PCZT")
                .create_orchard_proof(UnwrapErr(SysRng), proving_key()),
            Err(OrchardError::Parser(
                crate::orchard::ParseError::MissingAnchor
            ))
        ));
    }

    #[test]
    fn create_ironwood_proof_fails_when_anchor_absent() {
        let mut pczt = Creator::new(BranchId::Nu6_3.into(), 100, 133, None, None)
            .unwrap()
            .build()
            .unwrap();
        pczt.ironwood.actions.push(dummy_action());

        assert!(matches!(
            Prover::new(pczt)
                .expect("valid PCZT")
                .create_ironwood_proof(UnwrapErr(SysRng), proving_key()),
            Err(IronwoodError::Parser(
                crate::orchard::ParseError::MissingAnchor
            ))
        ));
    }

    /// An untouched, empty Orchard bundle has no actions, so the Prover accepts its
    /// absent anchor. Proving such a bundle is a no-op, and the wire anchor stays
    /// absent afterwards.
    #[test]
    fn create_orchard_proof_preserves_absent_anchor_for_untouched_bundle() {
        let pczt = Creator::new(BranchId::Nu6_3.into(), 100, 133, None, None)
            .unwrap()
            .build()
            .unwrap();

        let pczt = Prover::new(pczt)
            .expect("valid PCZT")
            .create_orchard_proof(UnwrapErr(SysRng), proving_key())
            .unwrap()
            .finish();

        assert_eq!(pczt.orchard, crate::orchard::EMPTY_ORCHARD);

        let bytes = pczt.clone().serialize().unwrap();
        assert_eq!(
            crate::parse(&bytes).unwrap().orchard,
            crate::orchard::EMPTY_ORCHARD
        );
    }

    /// See [`create_orchard_proof_preserves_absent_anchor_for_untouched_bundle`].
    #[test]
    fn create_ironwood_proof_preserves_absent_anchor_for_untouched_bundle() {
        let pczt = Creator::new(BranchId::Nu6_3.into(), 100, 133, None, None)
            .unwrap()
            .build()
            .unwrap();

        let pczt = Prover::new(pczt)
            .expect("valid PCZT")
            .create_ironwood_proof(UnwrapErr(SysRng), proving_key())
            .unwrap()
            .finish();

        assert_eq!(pczt.ironwood, crate::orchard::EMPTY_IRONWOOD);

        let bytes = pczt.clone().serialize().unwrap();
        assert_eq!(
            crate::parse(&bytes).unwrap().ironwood,
            crate::orchard::EMPTY_IRONWOOD
        );
    }
}
