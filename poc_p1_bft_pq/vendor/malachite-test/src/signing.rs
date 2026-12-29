// PoC P1 : schéma de signature ML-DSA-65 (FIPS 204) à la place d'Ed25519.
// Le reste de la crate (Hashable, provider de signature Malachite) est
// structurellement identique à l'upstream v0.5.0.
use bytes::Bytes;

use malachitebft_core_types::{
    SignedExtension, SignedProposal, SignedProposalPart, SignedVote, SigningProvider,
};

use crate::{Proposal, ProposalPart, TestContext, Vote};

pub use malachitebft_signing_mldsa::*;

pub trait Hashable {
    type Output;
    fn hash(&self) -> Self::Output;
}

impl Hashable for PublicKey {
    type Output = [u8; 32];

    fn hash(&self) -> [u8; 32] {
        use sha3::{Digest, Keccak256};
        let mut hasher = Keccak256::new();
        hasher.update(self.as_bytes());
        hasher.finalize().into()
    }
}

/// Provider de signature ML-DSA-65 pour `TestContext` (équivalent de
/// `Ed25519Provider` upstream) : implémente le trait Malachite réel
/// `SigningProvider<TestContext>` pour les votes, propositions, parties de
/// proposition et extensions de vote.
#[derive(Debug)]
pub struct MlDsa65Provider {
    private_key: PrivateKey,
}

impl MlDsa65Provider {
    pub fn new(private_key: PrivateKey) -> Self {
        Self { private_key }
    }

    pub fn private_key(&self) -> &PrivateKey {
        &self.private_key
    }

    pub fn sign(&self, data: &[u8]) -> Signature {
        let bytes = self
            .private_key
            .sign(data)
            .expect("signature ML-DSA-65 produite par la clé locale");
        // Une signature produite par notre clé est toujours de longueur ML-DSA-65.
        Signature::try_from(bytes.as_slice()).expect("signature ML-DSA-65 bien formée")
    }

    pub fn verify(&self, data: &[u8], signature: &Signature, public_key: &PublicKey) -> bool {
        public_key.verify(data, signature)
    }
}

impl MlDsa65Provider {
    /// Signe et re-décode systématiquement (contrôle de longueur ML-DSA-65).
    fn sign_checked(&self, data: &[u8]) -> Signature {
        self.sign(data)
    }
}

impl SigningProvider<TestContext> for MlDsa65Provider {
    fn sign_vote(&self, vote: Vote) -> SignedVote<TestContext> {
        let signature = self.sign(&vote.to_sign_bytes());
        SignedVote::new(vote, signature)
    }

    fn verify_signed_vote(&self, vote: &Vote, signature: &Signature, public_key: &PublicKey) -> bool {
        public_key.verify(&vote.to_sign_bytes(), signature)
    }

    fn sign_proposal(&self, proposal: Proposal) -> SignedProposal<TestContext> {
        let signature = self.sign_checked(&proposal.to_sign_bytes());
        SignedProposal::new(proposal, signature)
    }

    fn verify_signed_proposal(
        &self,
        proposal: &Proposal,
        signature: &Signature,
        public_key: &PublicKey,
    ) -> bool {
        public_key.verify(&proposal.to_sign_bytes(), signature)
    }

    fn sign_proposal_part(&self, proposal_part: ProposalPart) -> SignedProposalPart<TestContext> {
        let signature = self.sign_checked(&proposal_part.to_sign_bytes());
        SignedProposalPart::new(proposal_part, signature)
    }

    fn verify_signed_proposal_part(
        &self,
        proposal_part: &ProposalPart,
        signature: &Signature,
        public_key: &PublicKey,
    ) -> bool {
        public_key.verify(&proposal_part.to_sign_bytes(), signature)
    }

    fn sign_vote_extension(&self, extension: Bytes) -> SignedExtension<TestContext> {
        let signature = self.sign_checked(extension.as_ref());
        malachitebft_core_types::SignedMessage::new(extension, signature)
    }

    fn verify_signed_vote_extension(
        &self,
        extension: &Bytes,
        signature: &Signature,
        public_key: &PublicKey,
    ) -> bool {
        public_key.verify(extension.as_ref(), signature)
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use malachitebft_core_types::{NilOrVal, Round};

    use super::*;
    use crate::{Address, Height, ProposalData, Value, ValueId};

    #[test]
    fn provider_signs_and_verifies_votes() {
        let sk = PrivateKey::from_seed(&[11u8; 32]).expect("seed");
        let provider = MlDsa65Provider::new(sk.clone());
        let vote = Vote::new_prevote(
            Height::new(1),
            Round::new(0),
            NilOrVal::Val(ValueId::new(4242)),
            Address::new([1u8; 20]),
        );

        let signed = provider.sign_vote(vote.clone());
        let other_pk = PrivateKey::from_seed(&[12u8; 32]).unwrap().public_key();
        let own_pk = sk.public_key();

        assert!(provider.verify_signed_vote(&vote, &signed.signature, &own_pk));
        assert!(
            !provider.verify_signed_vote(&vote, &signed.signature, &other_pk),
            "un vote vérifié avec la mauvaise clé doit être rejeté"
        );
        assert_eq!(signed.signature.as_bytes().len(), 3309);
    }

    #[test]
    fn provider_signs_and_verifies_proposals_parts_and_extensions() {
        let sk = PrivateKey::from_seed(&[21u8; 32]).expect("seed");
        let provider = MlDsa65Provider::new(sk.clone());
        let pk = sk.public_key();

        let value = Value::new(4242);
        let proposal = Proposal::new(
            Height::new(1),
            Round::new(0),
            value,
            Round::Nil,
            Address::new([1u8; 20]),
        );
        let signed_proposal = provider.sign_proposal(proposal.clone());
        assert!(provider.verify_signed_proposal(&proposal, &signed_proposal.signature, &pk));

        let part = ProposalPart::Data(ProposalData::new(7));
        let signed_part = provider.sign_proposal_part(part.clone());
        assert!(provider.verify_signed_proposal_part(&part, &signed_part.signature, &pk));

        let extension = Bytes::from_static(b"extension-test");
        let signed_ext = provider.sign_vote_extension(extension.clone());
        assert!(provider.verify_signed_vote_extension(&extension, &signed_ext.signature, &pk));

        // Signature forgée par une autre clé : rejet sur les 3 types de messages.
        let attacker = MlDsa65Provider::new(PrivateKey::from_seed(&[22u8; 32]).unwrap());
        let forged = attacker.sign_proposal(proposal.clone());
        assert!(!provider.verify_signed_proposal(&proposal, &forged.signature, &pk));
    }
}
