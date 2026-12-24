"""Tests TDD du consensus BFT simplifié à deux tours et checkpoints."""

from __future__ import annotations

import warnings
from dataclasses import replace

import pytest

from le_maillon.crypto.fallback import SimulatedMLDSA65Backend
from le_maillon.crypto.mldsa import PQCryptoMLDSA65Backend
from le_maillon.domain.models import (
    BlockHeader,
    BlockProposal,
    Checkpoint,
    Vote,
)
from le_maillon.domain.serialization import (
    encode_fixed_bytes,
    encode_str,
    encode_u32,
)
from le_maillon.network.committee import select_committee
from le_maillon.network.consensus import (
    ConsensusEngine,
    VoteResult,
    sign_vote,
    vote_signing_payload,
)
from le_maillon.storage.active_node import ActiveNodeStorage
from le_maillon.util.ids import (
    compute_block_hash,
    compute_checkpoint_target_hash,
    compute_transactions_root,
)

ALL_NODE_IDS = ("node-0", "node-1", "node-2", "node-3", "node-4", "node-5")
COMMITTEE_NODE_IDS = ("node-0", "node-1", "node-2", "node-3")


@pytest.fixture(scope="module", params=["real", "fallback"])
def crypto_env(request):
    """Backend réel pqcrypto et second jeu fallback, sans écrire de secret."""
    mode = request.param
    keypairs = {}
    if mode == "real":
        backend = PQCryptoMLDSA65Backend()
        for node_id in ALL_NODE_IDS:
            keypairs[node_id] = backend.generate_keypair()
        assert backend.info.mode == "real"
    else:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            backend = SimulatedMLDSA65Backend(seed=9000)
        for index, node_id in enumerate(ALL_NODE_IDS):
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                node_backend = SimulatedMLDSA65Backend(seed=100 + index)
            keypairs[node_id] = node_backend.generate_keypair()
        assert backend.info.mode == "simulated"
    assert all(len(kp.public_key) == 1952 for kp in keypairs.values())
    assert all(len(kp.secret_key) == 4032 for kp in keypairs.values())
    return backend, keypairs


def make_proposal(
    *,
    height: int = 0,
    timestamp: int = 1_700_000_000,
    state_root: bytes | None = None,
) -> BlockProposal:
    transactions = ()
    root = b"\x03" * 32 if state_root is None else state_root
    header = BlockHeader(
        version=1,
        height=height,
        timestamp=timestamp,
        previous_hash=b"\x00" * 32,
        state_root=root,
        transactions_root=compute_transactions_root(transactions),
    )
    return BlockProposal(
        header=header,
        transactions=transactions,
        treasury_entries=(),
        proof_manifest=None,
    )


def make_committee(height: int = 0, seed: int = 17, size: int = 4):
    return select_committee(COMMITTEE_NODE_IDS, height, seed, size)


def make_vote(env, voter_id: str, height: int, round_name: str, target_hash: bytes):
    backend, keypairs = env
    return sign_vote(
        backend,
        keypairs[voter_id],
        height,
        round_name,
        target_hash,
        voter_id,
    )


def drain_after(engine: ConsensusEngine):
    return engine.drain_events()


# --- Payload et helper de signature -----------------------------------------


def test_vote_signing_payload_explicit_layout_and_stable_after_signing(crypto_env):
    backend, keypairs = crypto_env
    target = b"\xab" * 32
    unsigned = Vote(
        height=9,
        round="prepare",
        target_hash=target,
        voter_id="node-1",
        public_key=keypairs["node-1"].public_key,
        signature=b"\x00" * 3309,
    )
    payload_before = vote_signing_payload(unsigned)
    expected = b"".join(
        [
            encode_str("le-maillon:vote-signing:v1"),
            encode_u32(9),
            encode_str("prepare"),
            encode_fixed_bytes(target, 32),
            encode_str("node-1"),
            encode_fixed_bytes(keypairs["node-1"].public_key, 1952),
        ]
    )
    assert payload_before == expected

    signed = make_vote(crypto_env, "node-1", 9, "prepare", target)
    assert vote_signing_payload(signed) == payload_before
    assert len(signed.public_key) == 1952
    assert len(signed.signature) == 3309
    assert backend.verify(
        signed.public_key, payload_before, signed.signature
    ) is True


def test_vote_signature_rejects_altered_target_voter_key_and_signature(crypto_env):
    backend, _ = crypto_env
    target = b"\x11" * 32
    signed = make_vote(crypto_env, "node-0", 0, "prepare", target)
    assert backend.verify(
        signed.public_key, vote_signing_payload(signed), signed.signature
    )
    for altered in (
        replace(signed, target_hash=b"\x12" * 32),
        replace(signed, voter_id="node-1"),
        replace(
            signed,
            public_key=bytes([signed.public_key[0] ^ 1]) + signed.public_key[1:],
        ),
        replace(
            signed,
            signature=bytes([signed.signature[0] ^ 1]) + signed.signature[1:],
        ),
    ):
        assert backend.verify(
            altered.public_key,
            vote_signing_payload(altered),
            altered.signature,
        ) is False


# --- Proposition, quorum et finalisation ------------------------------------


def test_quorum_two_rounds_finalization_and_storage(crypto_env, tmp_path):
    backend, _ = crypto_env
    committee = make_committee()
    proposal = make_proposal(height=0)
    block_hash = compute_block_hash(proposal)
    db_path = tmp_path / "node.db"

    with ActiveNodeStorage(db_path) as storage:
        engine = ConsensusEngine(committee, backend, storage)

        # Seul le proposeur du comité peut proposer, à la hauteur courante.
        with pytest.raises(ValueError):
            engine.propose("node-not-proposer", proposal)
        with pytest.raises(ValueError):
            engine.propose(committee.proposer_id, make_proposal(height=1))
        assert engine.propose(committee.proposer_id, proposal) == block_hash

        members = list(committee.member_ids)
        # Deux prepares ne préparent pas.
        for voter in members[:2]:
            result = engine.submit_vote(
                make_vote(crypto_env, voter, 0, "prepare", block_hash)
            )
            assert isinstance(result, VoteResult)
            assert result.accepted and result.counted
            assert result.event is None
        state = engine.state(0, "prepare", block_hash)
        assert state.valid_votes == 2
        assert state.quorum == 3
        assert state.prepared is False
        assert state.finalized is False

        # Troisième prepare : quorum prepare atteint.
        result = engine.submit_vote(
            make_vote(crypto_env, members[2], 0, "prepare", block_hash)
        )
        assert result.accepted and result.counted
        state = engine.state(0, "prepare", block_hash)
        assert state.valid_votes == 3
        assert state.prepared is True
        assert state.finalized is False
        assert drain_after(engine) == []

        # Deux commits ne finalisent pas et n'écrivent rien.
        for voter in members[:2]:
            result = engine.submit_vote(
                make_vote(crypto_env, voter, 0, "commit", block_hash)
            )
            assert result.accepted and result.counted
            assert result.event is None
        state = engine.state(0, "commit", block_hash)
        assert state.valid_votes == 2
        assert state.finalized is False
        with pytest.raises(KeyError):
            storage.read_block(0)
        assert list(storage.iter_blocks()) == []

        # Troisième commit different : finalisation + écriture unique.
        result = engine.submit_vote(
            make_vote(crypto_env, members[3], 0, "commit", block_hash)
        )
        assert result.accepted and result.counted
        assert result.event == "BLOCK_FINALIZED"
        state = engine.state(0, "commit", block_hash)
        assert state.valid_votes == 3
        assert state.finalized is True
        assert drain_after(engine) == ["BLOCK_FINALIZED"]
        assert drain_after(engine) == []

        stored = storage.read_block(0)
        assert stored.proposal == proposal
        assert len(stored.prepare_votes) == 3
        assert len(stored.commit_votes) == 3
        assert [vote.voter_id for vote in stored.prepare_votes] == sorted(
            vote.voter_id for vote in stored.prepare_votes
        )
        assert [vote.voter_id for vote in stored.commit_votes] == sorted(
            vote.voter_id for vote in stored.commit_votes
        )
        assert all(len(vote.public_key) == 1952 for vote in stored.commit_votes)
        assert all(len(vote.signature) == 3309 for vote in stored.commit_votes)


def test_invalid_votes_are_rejected_without_mutation(crypto_env):
    backend, keypairs = crypto_env
    committee = make_committee()
    proposal = make_proposal(height=0)
    block_hash = compute_block_hash(proposal)
    engine = ConsensusEngine(committee, backend)
    engine.propose(committee.proposer_id, proposal)
    voter = committee.member_ids[0]

    valid_prepare = make_vote(crypto_env, voter, 0, "prepare", block_hash)
    bogus_round_vote = Vote(
        height=0,
        round="bogus",  # type: ignore[arg-type]
        target_hash=block_hash,
        voter_id=voter,
        public_key=keypairs[voter].public_key,
        signature=b"\x00" * 3309,
    )
    bogus_round_vote = replace(
        bogus_round_vote,
        signature=backend.sign(
            keypairs[voter],
            vote_signing_payload(bogus_round_vote),
        ),
    )

    bad_votes = [
        (replace(valid_prepare, signature=bytes([valid_prepare.signature[0] ^ 1]) + valid_prepare.signature[1:]), "bad-signature"),
        (make_vote(crypto_env, "node-4", 0, "prepare", block_hash), "non-member"),
        (make_vote(crypto_env, voter, 1, "prepare", block_hash), "wrong-height"),
        (make_vote(crypto_env, voter, 0, "prepare", b"\x99" * 32), "wrong-target"),
        (bogus_round_vote, "bad-round"),
        (make_vote(crypto_env, voter, 0, "commit", block_hash), "commit-before-prepare"),
    ]
    before_prepare = engine.state(0, "prepare", block_hash)
    before_commit = engine.state(0, "commit", block_hash)
    for bad_vote, label in bad_votes:
        result = engine.submit_vote(bad_vote)
        assert result.accepted is False, label
        assert result.counted is False, label
        assert result.event != "BLOCK_FINALIZED", label
        assert engine.state(0, "prepare", block_hash) == before_prepare, label
        assert engine.state(0, "commit", block_hash) == before_commit, label
        assert engine.drain_events() == [], label

    # L'entrée invalide n'a pas verrouillé le voter honnête.
    result = engine.submit_vote(valid_prepare)
    assert result.accepted and result.counted
    assert engine.state(0, "prepare", block_hash).valid_votes == 1


def test_propose_refuses_concurrent_duplicate_height_without_mutation(crypto_env):
    backend, _ = crypto_env
    committee = make_committee()
    first = make_proposal(height=0, timestamp=100)
    second = make_proposal(height=0, timestamp=200)
    engine = ConsensusEngine(committee, backend)
    first_hash = engine.propose(committee.proposer_id, first)
    assert engine.propose(committee.proposer_id, first) == first_hash
    with pytest.raises(ValueError):
        engine.propose(committee.proposer_id, second)
    assert engine.state(0, "prepare", first_hash).valid_votes == 0


# --- Équivocation, doublons et hashes concurrents ---------------------------


def test_double_vote_equivocation_fraud_and_exclusion_only_next_committee(
    crypto_env, tmp_path
):
    backend, _ = crypto_env
    committee = make_committee()
    proposal_a = make_proposal(height=0, timestamp=111)
    proposal_b = make_proposal(height=0, timestamp=222)
    hash_a = compute_block_hash(proposal_a)
    hash_b = compute_block_hash(proposal_b)
    assert hash_a != hash_b
    db_path = tmp_path / "node.db"

    with ActiveNodeStorage(db_path) as storage:
        engine = ConsensusEngine(
            committee,
            backend,
            storage,
            node_ids=ALL_NODE_IDS,
        )
        engine.propose(committee.proposer_id, proposal_a)

        voter = "node-1"
        first = engine.submit_vote(
            make_vote(crypto_env, voter, 0, "prepare", hash_a)
        )
        assert first.accepted and first.counted and first.event is None
        # Doublon identique : accepté mais jamais compté une seconde fois.
        duplicate = engine.submit_vote(
            make_vote(crypto_env, voter, 0, "prepare", hash_a)
        )
        assert duplicate.accepted is True
        assert duplicate.counted is False
        assert duplicate.event is None
        assert engine.state(0, "prepare", hash_a).valid_votes == 1

        # Second vote signé sur une autre cible valide : équivocation.
        fraud = engine.submit_vote(
            make_vote(crypto_env, voter, 0, "prepare", hash_b),
            proposal=proposal_b,
        )
        assert fraud.accepted is False
        assert fraud.counted is False
        assert fraud.event == "FRAUD_DETECTED"
        assert fraud.state.equivocators == (voter,)
        assert engine.state(0, "prepare", hash_a).valid_votes == 1
        assert engine.state(0, "prepare", hash_b).valid_votes == 0
        assert engine.drain_events() == ["FRAUD_DETECTED"]
        # Le premier vote reste valide dans le comité courant figé.
        assert voter in engine.committee.member_ids
        assert engine.committee == committee

        # Un autre membre peut voter pour B, mais A atteint le quorum prepare.
        assert engine.submit_vote(
            make_vote(crypto_env, "node-2", 0, "prepare", hash_b),
            proposal=proposal_b,
        ).accepted
        for voter_id in ("node-0", "node-3"):
            result = engine.submit_vote(
                make_vote(crypto_env, voter_id, 0, "prepare", hash_a)
            )
            assert result.accepted and result.counted
        assert engine.state(0, "prepare", hash_a).prepared is True
        assert engine.state(0, "prepare", hash_b).prepared is False
        assert engine.state(0, "prepare", hash_b).valid_votes == 1
        # Doublon du vote B : accepté mais non compté, sans nouvelle fraude.
        duplicate_b = engine.submit_vote(
            make_vote(crypto_env, "node-2", 0, "prepare", hash_b),
            proposal=proposal_b,
        )
        assert duplicate_b.accepted is True
        assert duplicate_b.counted is False
        assert engine.state(0, "prepare", hash_b).valid_votes == 1
        assert engine.state(0, "prepare", hash_b).equivocators == (voter,)

        # Finalisation de A uniquement.
        for voter_id in ("node-0", "node-1", "node-2"):
            result = engine.submit_vote(
                make_vote(crypto_env, voter_id, 0, "commit", hash_a)
            )
            assert result.accepted and result.counted
        assert engine.state(0, "commit", hash_a).finalized is True
        assert engine.state(0, "commit", hash_b).finalized is False
        assert storage.read_block(0).proposal == proposal_a
        assert list(storage.iter_blocks()) == [storage.read_block(0)]

        # La rotation n'a lieu qu'après finalité, et exclut l'équivoqueur.
        assert engine.advance_height().height == 1
        next_committee = engine.committee
        assert next_committee.height == 1
        assert voter not in next_committee.member_ids
        assert next_committee.member_ids == select_committee(
            ALL_NODE_IDS,
            1,
            committee.seed,
            4,
            excluded=frozenset({voter}),
        ).member_ids
        assert next_committee.quorum == 3
        with pytest.raises(ValueError):
            engine.propose(
                next_committee.proposer_id,
                make_proposal(height=0),
            )


def test_concurrent_hashes_never_both_finalized(crypto_env, tmp_path):
    backend, _ = crypto_env
    committee = make_committee()
    proposal_a = make_proposal(height=0, timestamp=1)
    proposal_b = make_proposal(height=0, timestamp=2)
    hash_a = compute_block_hash(proposal_a)
    hash_b = compute_block_hash(proposal_b)

    with ActiveNodeStorage(tmp_path / "node.db") as storage:
        engine = ConsensusEngine(committee, backend, storage)
        engine.propose(committee.proposer_id, proposal_a)
        members = list(committee.member_ids)

        # B obtient un prepare sans quorum, puis A atteint le quorum prepare.
        assert engine.submit_vote(
            make_vote(crypto_env, members[0], 0, "prepare", hash_b),
            proposal=proposal_b,
        ).accepted
        for voter in members[1:]:
            result = engine.submit_vote(
                make_vote(crypto_env, voter, 0, "prepare", hash_a)
            )
            assert result.accepted and result.counted

        state_a = engine.state(0, "prepare", hash_a)
        state_b = engine.state(0, "prepare", hash_b)
        assert state_a.prepared is True
        assert state_b.prepared is False
        assert state_b.valid_votes == 1

        # Toute tentative de commit B est refusée : B n'est pas préparé.
        refused_commit = engine.submit_vote(
            make_vote(crypto_env, members[0], 0, "commit", hash_b),
            proposal=proposal_b,
        )
        assert refused_commit.accepted is False
        assert refused_commit.counted is False
        assert engine.state(0, "commit", hash_b).valid_votes == 0

        for voter in members[1:]:
            assert engine.submit_vote(
                make_vote(crypto_env, voter, 0, "commit", hash_a)
            ).accepted
        assert engine.state(0, "commit", hash_a).finalized is True
        assert engine.state(0, "commit", hash_b).finalized is False
        blocks = list(storage.iter_blocks())
        assert len(blocks) == 1
        assert blocks[0].proposal == proposal_a
        assert engine.drain_events() == ["BLOCK_FINALIZED"]


def test_storage_failure_on_final_commit_rolls_back_vote_and_state(crypto_env):
    backend, _ = crypto_env
    committee = make_committee()
    proposal = make_proposal(height=0)
    block_hash = compute_block_hash(proposal)
    members = list(committee.member_ids)

    class FlakyStorage:
        def __init__(self) -> None:
            self.calls = 0
            self.appended = []

        def append_block(self, block) -> None:
            self.calls += 1
            if self.calls == 1:
                raise RuntimeError("panne SQLite simulée")
            self.appended.append(block)

    flaky = FlakyStorage()
    engine = ConsensusEngine(committee, backend, flaky)
    engine.propose(committee.proposer_id, proposal)
    for voter in members[:3]:
        assert engine.submit_vote(
            make_vote(crypto_env, voter, 0, "prepare", block_hash)
        ).counted
    assert engine.state(0, "prepare", block_hash).prepared is True
    for voter in members[:2]:
        assert engine.submit_vote(
            make_vote(crypto_env, voter, 0, "commit", block_hash)
        ).counted
    assert engine.state(0, "commit", block_hash).valid_votes == 2

    with pytest.raises(RuntimeError, match="panne SQLite"):
        engine.submit_vote(
            make_vote(crypto_env, members[2], 0, "commit", block_hash)
        )

    state = engine.state(0, "commit", block_hash)
    assert state.valid_votes == 2
    assert state.finalized is False
    assert engine.drain_events() == []
    assert engine._view.locks.get(("commit", members[2])) is None

    # Remplacement par un stockage sain : le même troisième commit réussit.
    healthy = ActiveNodeStorage(":memory:")
    try:
        engine._storage = healthy
        replayed = engine.submit_vote(
            make_vote(crypto_env, members[2], 0, "commit", block_hash)
        )
        assert replayed.accepted is True
        assert replayed.counted is True
        assert replayed.event == "BLOCK_FINALIZED"
        state = engine.state(0, "commit", block_hash)
        assert state.valid_votes == 3
        assert state.finalized is True
        assert engine.drain_events() == ["BLOCK_FINALIZED"]
        stored = healthy.read_block(0)
        assert stored.proposal == proposal
        assert len(stored.commit_votes) == 3
    finally:
        healthy.close()


def test_prepare_for_other_hash_refused_after_prepare_quorum(crypto_env):
    backend, _ = crypto_env
    committee = make_committee()
    proposal_a = make_proposal(height=0, timestamp=1)
    proposal_b = make_proposal(height=0, timestamp=2)
    hash_a = compute_block_hash(proposal_a)
    hash_b = compute_block_hash(proposal_b)
    engine = ConsensusEngine(committee, backend)
    engine.propose(committee.proposer_id, proposal_a)
    members = list(committee.member_ids)
    for voter in members[:3]:
        assert engine.submit_vote(
            make_vote(crypto_env, voter, 0, "prepare", hash_a)
        ).accepted
    assert engine.state(0, "prepare", hash_a).prepared is True
    assert engine.state(0, "prepare", hash_a).valid_votes == 3

    # Le quatrième membre, honnête et non verrouillé, tente un prepare B.
    rejected = engine.submit_vote(
        make_vote(crypto_env, members[3], 0, "prepare", hash_b),
        proposal=proposal_b,
    )
    assert rejected.accepted is False
    assert rejected.counted is False
    assert rejected.event is None
    state_b = engine.state(0, "prepare", hash_b)
    assert state_b.valid_votes == 0
    assert state_b.prepared is False
    assert state_b.equivocators == ()
    assert engine.drain_events() == []
    # Le membre reste libre de voter A, sans verrou résiduel.
    assert engine.submit_vote(
        make_vote(crypto_env, members[3], 0, "prepare", hash_a)
    ).counted


# --- Checkpoint -------------------------------------------------------------


def test_checkpoint_correct_target_quorum_and_wrong_target(crypto_env):
    backend, _ = crypto_env
    committee = make_committee()
    proposal = make_proposal(height=0)
    block_hash = compute_block_hash(proposal)
    checkpoint = Checkpoint(
        height=0,
        block_hash=block_hash,
        state_root=proposal.header.state_root,
        votes=(),
    )
    target = compute_checkpoint_target_hash(
        0,
        block_hash,
        proposal.header.state_root,
    )
    engine = ConsensusEngine(committee, backend)
    engine.propose(committee.proposer_id, proposal)
    assert engine.propose_checkpoint(checkpoint) == target

    members = list(committee.member_ids)
    # Cible incorrecte : refusée sans mutation.
    wrong_target = b"\x44" * 32
    wrong = engine.submit_vote(
        make_vote(crypto_env, members[0], 0, "checkpoint", wrong_target)
    )
    assert wrong.accepted is False
    assert wrong.counted is False
    assert engine.state(0, "checkpoint", wrong_target).valid_votes == 0
    assert engine.state(0, "checkpoint", target).valid_votes == 0

    for voter in members[:2]:
        result = engine.submit_vote(
            make_vote(crypto_env, voter, 0, "checkpoint", target)
        )
        assert result.accepted and result.counted
        assert result.event is None
    state = engine.state(0, "checkpoint", target)
    assert state.valid_votes == 2
    assert state.quorum == 3
    assert state.finalized is False
    assert engine.drain_events() == []

    result = engine.submit_vote(
        make_vote(crypto_env, members[2], 0, "checkpoint", target)
    )
    assert result.accepted and result.counted
    assert result.event == "CHECKPOINT_FINALIZED"
    state = engine.state(0, "checkpoint", target)
    assert state.valid_votes == 3
    assert state.finalized is True
    assert engine.drain_events() == ["CHECKPOINT_FINALIZED"]
    # Le hash de la proposal et la finalité du bloc ne sont pas modifiés.
    assert engine.state(0, "prepare", block_hash).finalized is False
    assert engine.state(0, "commit", block_hash).finalized is False
    with pytest.raises(ValueError):
        engine.advance_height()


def test_propose_checkpoint_rejects_wrong_height(crypto_env):
    backend, _ = crypto_env
    committee = make_committee()
    engine = ConsensusEngine(committee, backend)
    bad_checkpoint = Checkpoint(
        height=1,
        block_hash=b"\x01" * 32,
        state_root=b"\x02" * 32,
        votes=(),
    )
    with pytest.raises(ValueError):
        engine.propose_checkpoint(bad_checkpoint)


# --- Partition et rotation --------------------------------------------------


def test_partition_without_quorum_then_same_round_resumes_and_rotation(
    crypto_env,
):
    backend, _ = crypto_env
    committee = make_committee()
    proposal = make_proposal(height=0)
    block_hash = compute_block_hash(proposal)
    engine = ConsensusEngine(committee, backend)
    engine.propose(committee.proposer_id, proposal)
    members = list(committee.member_ids)

    # Groupe minoritaire : deux prepares seulement, pas de finalité.
    for voter in members[:2]:
        assert engine.submit_vote(
            make_vote(crypto_env, voter, 0, "prepare", block_hash)
        ).counted
    assert engine.state(0, "prepare", block_hash).prepared is False
    assert engine.state(0, "prepare", block_hash).valid_votes == 2
    with pytest.raises(ValueError):
        engine.advance_height()
    assert engine.committee == committee
    assert engine.committee.height == 0
    assert engine.drain_events() == []

    # Guérison : le même tour reprend et atteint le quorum.
    for voter in members[2:]:
        assert engine.submit_vote(
            make_vote(crypto_env, voter, 0, "prepare", block_hash)
        ).counted
    state = engine.state(0, "prepare", block_hash)
    assert state.valid_votes == 4
    assert state.prepared is True

    # Partition au tour commit : deux commits ne finalisent pas.
    for voter in members[:2]:
        assert engine.submit_vote(
            make_vote(crypto_env, voter, 0, "commit", block_hash)
        ).counted
    with pytest.raises(ValueError):
        engine.advance_height()
    assert engine.state(0, "commit", block_hash).finalized is False
    assert engine.drain_events() == []

    # Guérison : reprise du même tour, finalisation puis rotation.
    result = engine.submit_vote(
        make_vote(crypto_env, members[2], 0, "commit", block_hash)
    )
    assert result.accepted and result.counted
    assert result.event == "BLOCK_FINALIZED"
    assert engine.state(0, "commit", block_hash).finalized is True
    assert engine.committee == committee
    assert drain_after(engine) == ["BLOCK_FINALIZED"]

    rotated = engine.advance_height()
    assert rotated.height == 1
    assert engine.committee == rotated
    assert rotated.member_ids == select_committee(
        COMMITTEE_NODE_IDS,
        1,
        committee.seed,
        4,
    ).member_ids
    # Pas de rotation automatique au-delà d'une hauteur non finalisée.
    with pytest.raises(ValueError):
        engine.advance_height()
