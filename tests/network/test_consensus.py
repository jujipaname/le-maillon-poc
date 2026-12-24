"""Tests TDD du consensus BFT simplifié à deux tours et checkpoints."""

from __future__ import annotations

import warnings
from dataclasses import replace

import pytest

import le_maillon.network.consensus as consensus_module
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
from le_maillon.network.committee import required_quorum, select_committee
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


def make_member_keys(env, node_ids=COMMITTEE_NODE_IDS):
    _, keypairs = env
    return {node_id: keypairs[node_id].public_key for node_id in node_ids}


def make_attacker_keypair(env):
    backend, _ = env
    if backend.info.mode == "real":
        return backend.generate_keypair()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        attacker_backend = SimulatedMLDSA65Backend(seed=424242)
    return attacker_backend.generate_keypair()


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
        engine = ConsensusEngine(
            committee,
            backend,
            storage,
            member_keys=make_member_keys(crypto_env),
        )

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
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )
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
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )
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
            member_keys=make_member_keys(crypto_env, ALL_NODE_IDS),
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
        engine = ConsensusEngine(
            committee,
            backend,
            storage,
            member_keys=make_member_keys(crypto_env),
        )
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
    engine = ConsensusEngine(
        committee,
        backend,
        flaky,
        member_keys=make_member_keys(crypto_env),
    )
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
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )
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
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )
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
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )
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
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )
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


# --- Identité, invariants, portée d'exclusion et gardes ---------------------


def test_identity_spoofing_with_foreign_key_rejected_without_fraud_or_quorum(
    crypto_env,
):
    backend, keypairs = crypto_env
    committee = make_committee()
    proposal = make_proposal(height=0)
    block_hash = compute_block_hash(proposal)
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )
    engine.propose(committee.proposer_id, proposal)
    attacker = make_attacker_keypair(crypto_env)
    honest_keys = {keypairs[node_id].public_key for node_id in committee.member_ids}
    assert attacker.public_key not in honest_keys

    for round_name in ("prepare", "commit"):
        for voter_id in committee.member_ids:
            forged = sign_vote(
                backend,
                attacker,
                0,
                round_name,
                block_hash,
                voter_id,
            )
            result = engine.submit_vote(forged)
            assert result.accepted is False
            assert result.counted is False
            assert result.event is None
            assert result.state.equivocators == ()
            assert engine.state(0, round_name, block_hash).valid_votes == 0
            assert engine.drain_events() == []

    # Les membres honnêtes restent libres : aucun lock ni accusation parasite.
    for voter_id in committee.member_ids[:3]:
        result = engine.submit_vote(
            make_vote(crypto_env, voter_id, 0, "prepare", block_hash)
        )
        assert result.accepted and result.counted
    state = engine.state(0, "prepare", block_hash)
    assert state.valid_votes == 3
    assert state.equivocators == ()


def test_engine_rejects_malformed_committee_and_registry(crypto_env):
    backend, _ = crypto_env
    base = make_committee()
    keys = make_member_keys(crypto_env)

    with pytest.raises((TypeError, ValueError)):
        ConsensusEngine(base, backend)

    def assert_invalid(committee=base, member_keys=keys, **kwargs):
        with pytest.raises((ValueError, TypeError)):
            ConsensusEngine(
                committee,
                backend,
                member_keys=member_keys,
                **kwargs,
            )

    assert_invalid(member_keys=None)
    assert_invalid(member_keys={})
    incomplete = {
        node_id: key
        for node_id, key in keys.items()
        if node_id != base.member_ids[0]
    }
    assert_invalid(member_keys=incomplete)
    bad_length = dict(keys)
    bad_length[base.member_ids[0]] = b"\x01" * 1951
    assert_invalid(member_keys=bad_length)
    duplicate_key = dict(keys)
    duplicate_key[base.member_ids[1]] = duplicate_key[base.member_ids[0]]
    assert_invalid(member_keys=duplicate_key)

    ids = base.member_ids
    assert_invalid(
        replace(base, member_ids=ids[:3], quorum=required_quorum(3))
    )
    many_ids = tuple(f"n-{index:02d}" for index in range(51))
    assert_invalid(
        replace(base, member_ids=many_ids, quorum=required_quorum(51)),
        member_keys=keys,
    )
    assert_invalid(
        replace(
            base,
            member_ids=(ids[0], ids[0], ids[1], ids[2]),
            proposer_id=ids[0],
        )
    )
    assert_invalid(
        replace(
            base,
            member_ids=(ids[0], ids[1], ids[2], ""),
            proposer_id=ids[0],
        )
    )
    assert_invalid(replace(base, proposer_id="absent"))
    assert_invalid(replace(base, quorum=2))
    assert_invalid(replace(base, quorum=4))
    assert_invalid(replace(base, height=-1))
    assert_invalid(replace(base, height=True))
    assert_invalid(replace(base, height=2**32))
    assert_invalid(replace(base, seed="x"))
    assert_invalid(replace(base, seed=True))

    assert_invalid(node_ids="node-0")
    assert_invalid(node_ids=ids[:3])
    assert_invalid(node_ids=(ids[0], ids[0], ids[1], ids[2]))
    assert_invalid(requested_size=0)
    assert_invalid(requested_size=True)
    assert_invalid(requested_size="4")
    assert_invalid(requested_size=3)
    assert_invalid(
        node_ids=ALL_NODE_IDS,
        member_keys=make_member_keys(crypto_env),
    )


def _find_reintegration_seed(nodes, size=4):
    for seed in range(500):
        committee_0 = select_committee(nodes, 0, seed, size)
        equivocator = committee_0.member_ids[1]
        committee_2 = select_committee(nodes, 2, seed, size)
        if equivocator in committee_2.member_ids:
            return seed, committee_0, equivocator, committee_2
    raise AssertionError("aucune graine de réintégration trouvée")


def test_equivocator_excluded_only_from_immediately_following_committee(
    crypto_env,
):
    backend, _ = crypto_env
    five_nodes = ALL_NODE_IDS[:5]
    seed, committee_0, equivocator, expected_committee_2 = (
        _find_reintegration_seed(five_nodes)
    )
    keys = make_member_keys(crypto_env, five_nodes)
    proposal_a = make_proposal(height=0, timestamp=111)
    proposal_b = make_proposal(height=0, timestamp=222)
    hash_a = compute_block_hash(proposal_a)
    hash_b = compute_block_hash(proposal_b)
    engine = ConsensusEngine(
        committee_0,
        backend,
        node_ids=five_nodes,
        member_keys=keys,
    )
    engine.propose(committee_0.proposer_id, proposal_a)

    assert engine.submit_vote(
        make_vote(crypto_env, equivocator, 0, "prepare", hash_a)
    ).counted
    fraud = engine.submit_vote(
        make_vote(crypto_env, equivocator, 0, "prepare", hash_b),
        proposal=proposal_b,
    )
    assert fraud.event == "FRAUD_DETECTED"
    assert engine.state(0, "prepare", hash_a).equivocators == (equivocator,)

    other_members = [
        node_id
        for node_id in committee_0.member_ids
        if node_id != equivocator
    ]
    for voter_id in other_members[:2]:
        assert engine.submit_vote(
            make_vote(crypto_env, voter_id, 0, "prepare", hash_a)
        ).counted
    for voter_id in committee_0.member_ids[:3]:
        result = engine.submit_vote(
            make_vote(crypto_env, voter_id, 0, "commit", hash_a)
        )
        assert result.accepted and result.counted
    assert engine.state(0, "commit", hash_a).finalized is True

    committee_1 = engine.advance_height()
    assert committee_1.height == 1
    assert equivocator not in committee_1.member_ids
    assert committee_1.member_ids == select_committee(
        five_nodes,
        1,
        seed,
        4,
        excluded=frozenset({equivocator}),
    ).member_ids
    assert engine.state(1, "prepare", hash_a).equivocators == ()
    assert engine.state(0, "prepare", hash_a).equivocators == (equivocator,)

    proposal_1 = make_proposal(height=1)
    hash_1 = compute_block_hash(proposal_1)
    engine.propose(committee_1.proposer_id, proposal_1)
    for voter_id in committee_1.member_ids[:3]:
        assert engine.submit_vote(
            make_vote(crypto_env, voter_id, 1, "prepare", hash_1)
        ).counted
    for voter_id in committee_1.member_ids[:3]:
        result = engine.submit_vote(
            make_vote(crypto_env, voter_id, 1, "commit", hash_1)
        )
        assert result.accepted and result.counted
    assert engine.state(1, "commit", hash_1).finalized is True

    committee_2 = engine.advance_height()
    assert committee_2.height == 2
    assert equivocator in committee_2.member_ids
    assert committee_2.member_ids == expected_committee_2.member_ids
    assert engine.state(2, "prepare", hash_1).equivocators == ()
    assert engine.state(1, "prepare", hash_1).equivocators == ()
    assert engine.state(0, "prepare", hash_a).equivocators == (equivocator,)


def test_four_node_exclusion_blocks_rotation_without_mutating_current_committee(
    crypto_env,
):
    backend, _ = crypto_env
    committee = make_committee()
    proposal_a = make_proposal(height=0, timestamp=1)
    proposal_b = make_proposal(height=0, timestamp=2)
    hash_a = compute_block_hash(proposal_a)
    hash_b = compute_block_hash(proposal_b)
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )
    engine.propose(committee.proposer_id, proposal_a)
    equivocator = committee.member_ids[0]

    assert engine.submit_vote(
        make_vote(crypto_env, equivocator, 0, "prepare", hash_a)
    ).counted
    assert engine.submit_vote(
        make_vote(crypto_env, equivocator, 0, "prepare", hash_b),
        proposal=proposal_b,
    ).event == "FRAUD_DETECTED"
    for voter_id in committee.member_ids[1:3]:
        assert engine.submit_vote(
            make_vote(crypto_env, voter_id, 0, "prepare", hash_a)
        ).counted
    for voter_id in committee.member_ids[:3]:
        assert engine.submit_vote(
            make_vote(crypto_env, voter_id, 0, "commit", hash_a)
        ).counted
    assert engine.state(0, "commit", hash_a).finalized is True

    with pytest.raises(ValueError):
        engine.advance_height()
    assert engine.committee == committee
    assert engine.committee.height == 0
    assert equivocator in engine.committee.member_ids
    assert engine.state(0, "commit", hash_a).finalized is True
    with pytest.raises(ValueError):
        engine.state(1, "prepare", hash_a)


def test_state_validates_round_and_checkpoint_target(crypto_env):
    backend, _ = crypto_env
    engine = ConsensusEngine(
        make_committee(), backend, member_keys=make_member_keys(crypto_env)
    )
    with pytest.raises(ValueError):
        engine.state(0, "checkpoint", None)
    with pytest.raises(ValueError):
        engine.state(0, "checkpoint", b"\x00" * 31)
    with pytest.raises(ValueError):
        engine.state(0, "checkpoint", b"\x00" * 33)
    with pytest.raises(ValueError):
        engine.state(0, "bogus", b"\x00" * 32)
    with pytest.raises(ValueError):
        engine.state(0, "prepare", bytearray(32))
    state = engine.state(0, "checkpoint", b"\x00" * 32)
    assert state.prepared is False
    assert state.finalized is False


def test_malformed_proposal_and_checkpoint_inputs_are_rejected(crypto_env):
    backend, _ = crypto_env
    committee = make_committee()
    proposal = make_proposal(height=0)
    block_hash = compute_block_hash(proposal)
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )
    engine.propose(committee.proposer_id, proposal)
    voter_id = committee.member_ids[0]
    malformed_proposal = replace(proposal, header=None)  # type: ignore[arg-type]
    before_prepare = engine.state(0, "prepare", block_hash)
    before_commit = engine.state(0, "commit", block_hash)

    vote = make_vote(crypto_env, voter_id, 0, "prepare", block_hash)
    result = engine.submit_vote(vote, proposal=malformed_proposal)
    assert result.accepted is False
    assert result.counted is False
    assert result.event is None
    assert engine.state(0, "prepare", block_hash) == before_prepare
    assert engine.state(0, "commit", block_hash) == before_commit
    assert engine.drain_events() == []

    with pytest.raises(ValueError):
        engine.propose(committee.proposer_id, malformed_proposal)

    malformed_checkpoint = Checkpoint(
        height=0,
        block_hash=b"\x01" * 31,
        state_root=b"\x02" * 32,
        votes=(),
    )
    target = b"\x33" * 32
    checkpoint_vote = make_vote(
        crypto_env, voter_id, 0, "checkpoint", target
    )
    result = engine.submit_vote(
        checkpoint_vote, checkpoint=malformed_checkpoint
    )
    assert result.accepted is False
    assert result.counted is False
    assert result.event is None
    assert engine.state(0, "checkpoint", target).valid_votes == 0
    assert engine.drain_events() == []


def test_commit_and_checkpoint_equivocations_are_detected(crypto_env):
    backend, _ = crypto_env
    committee = make_committee()
    members = list(committee.member_ids)
    proposal_a = make_proposal(height=0, timestamp=11)
    proposal_b = make_proposal(height=0, timestamp=22)
    hash_a = compute_block_hash(proposal_a)
    hash_b = compute_block_hash(proposal_b)
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )
    engine.propose(committee.proposer_id, proposal_a)
    for voter_id in members[:3]:
        assert engine.submit_vote(
            make_vote(crypto_env, voter_id, 0, "prepare", hash_a)
        ).counted
    assert engine.submit_vote(
        make_vote(crypto_env, members[0], 0, "commit", hash_a)
    ).counted
    commit_fraud = engine.submit_vote(
        make_vote(crypto_env, members[0], 0, "commit", hash_b),
        proposal=proposal_b,
    )
    assert commit_fraud.accepted is False
    assert commit_fraud.counted is False
    assert commit_fraud.event == "FRAUD_DETECTED"
    assert commit_fraud.state.equivocators == (members[0],)
    assert engine.state(0, "commit", hash_a).valid_votes == 1
    assert engine.state(0, "commit", hash_b).valid_votes == 0
    assert engine.drain_events() == ["FRAUD_DETECTED"]

    checkpoint_a = Checkpoint(
        height=0,
        block_hash=hash_a,
        state_root=proposal_a.header.state_root,
        votes=(),
    )
    checkpoint_b = Checkpoint(
        height=0,
        block_hash=hash_b,
        state_root=proposal_b.header.state_root,
        votes=(),
    )
    target_a = engine.propose_checkpoint(checkpoint_a)
    target_b = engine.propose_checkpoint(checkpoint_b)
    assert target_a != target_b
    assert engine.submit_vote(
        make_vote(crypto_env, members[1], 0, "checkpoint", target_a)
    ).counted
    checkpoint_fraud = engine.submit_vote(
        make_vote(crypto_env, members[1], 0, "checkpoint", target_b),
        checkpoint=checkpoint_b,
    )
    assert checkpoint_fraud.accepted is False
    assert checkpoint_fraud.counted is False
    assert checkpoint_fraud.event == "FRAUD_DETECTED"
    assert engine.state(0, "checkpoint", target_a).valid_votes == 1
    assert engine.state(0, "checkpoint", target_b).valid_votes == 0
    assert engine.drain_events() == ["FRAUD_DETECTED"]


def test_concurrent_checkpoints_only_one_finalizes(crypto_env):
    backend, _ = crypto_env
    committee = make_committee()
    members = list(committee.member_ids)
    proposal_a = make_proposal(height=0, timestamp=1)
    proposal_b = make_proposal(height=0, timestamp=2)
    hash_a = compute_block_hash(proposal_a)
    hash_b = compute_block_hash(proposal_b)
    checkpoint_a = Checkpoint(
        height=0,
        block_hash=hash_a,
        state_root=proposal_a.header.state_root,
        votes=(),
    )
    checkpoint_b = Checkpoint(
        height=0,
        block_hash=hash_b,
        state_root=proposal_b.header.state_root,
        votes=(),
    )
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )
    target_a = engine.propose_checkpoint(checkpoint_a)
    target_b = engine.propose_checkpoint(checkpoint_b)
    assert engine.submit_vote(
        make_vote(crypto_env, members[0], 0, "checkpoint", target_a)
    ).counted
    assert engine.submit_vote(
        make_vote(crypto_env, members[1], 0, "checkpoint", target_a)
    ).counted
    assert engine.submit_vote(
        make_vote(crypto_env, members[2], 0, "checkpoint", target_b)
    ).counted
    result = engine.submit_vote(
        make_vote(crypto_env, members[3], 0, "checkpoint", target_a)
    )
    assert result.accepted and result.counted
    assert result.event == "CHECKPOINT_FINALIZED"
    state_a = engine.state(0, "checkpoint", target_a)
    state_b = engine.state(0, "checkpoint", target_b)
    assert state_a.finalized is True
    assert state_b.finalized is False
    assert state_b.valid_votes == 1
    assert engine.drain_events() == ["CHECKPOINT_FINALIZED"]
    duplicate_b = engine.submit_vote(
        make_vote(crypto_env, members[2], 0, "checkpoint", target_b)
    )
    assert duplicate_b.accepted is False
    assert duplicate_b.counted is False
    assert duplicate_b.event is None
    assert engine.state(0, "checkpoint", target_b).valid_votes == 1
    assert engine.drain_events() == []


def test_storage_failure_preserves_queued_events_and_rolls_back_new_proposal(
    crypto_env,
):
    backend, _ = crypto_env
    committee = make_committee()
    members = list(committee.member_ids)
    proposal_a = make_proposal(height=0, timestamp=111)
    proposal_b = make_proposal(height=0, timestamp=222)
    hash_a = compute_block_hash(proposal_a)
    hash_b = compute_block_hash(proposal_b)

    class FailingStorage:
        def append_block(self, block) -> None:
            raise RuntimeError("panne SQLite simulée")

    engine = ConsensusEngine(
        committee,
        backend,
        FailingStorage(),
        member_keys=make_member_keys(crypto_env),
    )
    engine.propose(committee.proposer_id, proposal_a)
    assert engine.submit_vote(
        make_vote(crypto_env, members[0], 0, "prepare", hash_a)
    ).counted
    assert engine.submit_vote(
        make_vote(crypto_env, members[0], 0, "prepare", hash_b),
        proposal=proposal_b,
    ).event == "FRAUD_DETECTED"
    for voter_id in members[1:3]:
        assert engine.submit_vote(
            make_vote(crypto_env, voter_id, 0, "prepare", hash_a)
        ).counted
    for voter_id in members[:2]:
        assert engine.submit_vote(
            make_vote(crypto_env, voter_id, 0, "commit", hash_a)
        ).counted

    # Le troisième commit fournit une proposal absente juste avant l'échec.
    engine._view.proposals.pop(hash_a)
    with pytest.raises(RuntimeError, match="panne SQLite"):
        engine.submit_vote(
            make_vote(crypto_env, members[2], 0, "commit", hash_a),
            proposal=proposal_a,
        )

    assert engine.drain_events() == ["FRAUD_DETECTED"]
    assert hash_a not in engine._view.proposals
    state = engine.state(0, "commit", hash_a)
    assert state.valid_votes == 2
    assert state.finalized is False
    assert engine._view.locks.get(("commit", members[2])) is None
    assert engine.state(0, "prepare", hash_a).equivocators == (members[0],)


def test_checkpoint_newly_provided_is_rolled_back_on_atomic_failure(
    crypto_env, monkeypatch
):
    backend, _ = crypto_env
    committee = make_committee()
    members = list(committee.member_ids)
    proposal = make_proposal(height=0)
    block_hash = compute_block_hash(proposal)
    checkpoint = Checkpoint(
        height=0,
        block_hash=block_hash,
        state_root=proposal.header.state_root,
        votes=(),
    )
    target = compute_checkpoint_target_hash(
        0, block_hash, proposal.header.state_root
    )
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )
    original_round_state = engine._round_state

    def failing_round_state(view, round_name, target_hash):
        if round_name == "checkpoint" and target_hash == target:
            raise RuntimeError("panne après mutation")
        return original_round_state(view, round_name, target_hash)

    monkeypatch.setattr(engine, "_round_state", failing_round_state)
    vote = make_vote(crypto_env, members[0], 0, "checkpoint", target)
    with pytest.raises(RuntimeError, match="panne après mutation"):
        engine.submit_vote(vote, checkpoint=checkpoint)
    monkeypatch.setattr(engine, "_round_state", original_round_state)

    assert target not in engine._view.checkpoints
    assert engine.state(0, "checkpoint", target).valid_votes == 0
    assert engine._view.locks.get(("checkpoint", members[0])) is None
    assert engine.drain_events() == []


# --- Durcissement checkpoint et types de vote -------------------------------


def make_checkpoint(proposal: BlockProposal, votes=()) -> Checkpoint:
    return Checkpoint(
        height=proposal.header.height,
        block_hash=compute_block_hash(proposal),
        state_root=proposal.header.state_root,
        votes=votes,
    )


def checkpoint_target(checkpoint: Checkpoint) -> bytes:
    return compute_checkpoint_target_hash(
        checkpoint.height,
        checkpoint.block_hash,
        checkpoint.state_root,
    )


def checkpoint_with_votes(crypto_env, proposal: BlockProposal, voters):
    target = checkpoint_target(make_checkpoint(proposal))
    votes = tuple(
        make_vote(crypto_env, voter, 0, "checkpoint", target)
        for voter in voters
    )
    return make_checkpoint(proposal, votes=votes), target


class _StrSubclass(str):
    pass


class _UnhashableStrSubclass(str):
    __hash__ = None


class _BytesSubclass(bytes):
    pass


class _UnhashableBytesSubclass(bytes):
    __hash__ = None


class _IntSubclass(int):
    pass


MALFORMED_VOTE_CASES = (
    "voter-str-subclass",
    "voter-unhashable-str",
    "voter-empty",
    "height-bool",
    "height-int-subclass",
    "round-invalid",
    "round-str-subclass",
    "target-bytes-subclass",
    "target-unhashable-bytes",
    "target-short",
    "public-key-short",
    "public-key-bytes-subclass",
    "signature-short",
    "signature-bytes-subclass",
    "non-vote",
)


def make_malformed_vote(crypto_env, voter_id: str, target: bytes, case: str):
    valid = make_vote(crypto_env, voter_id, 0, "checkpoint", target)
    if case == "voter-str-subclass":
        return replace(valid, voter_id=_StrSubclass(voter_id))
    if case == "voter-unhashable-str":
        return replace(valid, voter_id=_UnhashableStrSubclass(voter_id))
    if case == "voter-empty":
        return replace(valid, voter_id="")
    if case == "height-bool":
        return replace(valid, height=False)
    if case == "height-int-subclass":
        return replace(valid, height=_IntSubclass(0))
    if case == "round-invalid":
        return replace(valid, round="bogus")
    if case == "round-str-subclass":
        return replace(valid, round=_StrSubclass("checkpoint"))
    if case == "target-bytes-subclass":
        return replace(valid, target_hash=_BytesSubclass(target))
    if case == "target-unhashable-bytes":
        return replace(valid, target_hash=_UnhashableBytesSubclass(target))
    if case == "target-short":
        return replace(valid, target_hash=target[:-1])
    if case == "public-key-short":
        return replace(valid, public_key=valid.public_key[:-1])
    if case == "public-key-bytes-subclass":
        return replace(valid, public_key=_BytesSubclass(valid.public_key))
    if case == "signature-short":
        return replace(valid, signature=valid.signature[:-1])
    if case == "signature-bytes-subclass":
        return replace(valid, signature=_BytesSubclass(valid.signature))
    if case == "non-vote":
        return object()
    raise AssertionError(f"cas inconnu: {case}")


@pytest.mark.parametrize("entry", ["propose", "submit"])
@pytest.mark.parametrize(
    "bad_votes",
    [None, [], ("not-a-vote",)],
    ids=["none", "list", "non-vote"],
)
def test_checkpoint_rejects_invalid_votes_container_at_both_entries(
    crypto_env, entry, bad_votes
):
    backend, _ = crypto_env
    committee = make_committee()
    proposal = make_proposal(height=0)
    checkpoint = make_checkpoint(proposal, votes=bad_votes)
    target = checkpoint_target(checkpoint)
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )

    if entry == "propose":
        with pytest.raises(ValueError):
            engine.propose_checkpoint(checkpoint)
    else:
        voter = committee.member_ids[0]
        result = engine.submit_vote(
            make_vote(crypto_env, voter, 0, "checkpoint", target),
            checkpoint=checkpoint,
        )
        assert result.accepted is False
        assert result.counted is False
        assert result.event is None

    assert target not in engine._view.checkpoints
    state = engine.state(0, "checkpoint", target)
    assert state.valid_votes == 0
    assert state.finalized is False
    assert engine.drain_events() == []


def test_checkpoint_votes_none_cannot_be_finalized_by_external_votes(
    crypto_env,
):
    backend, _ = crypto_env
    committee = make_committee()
    proposal = make_proposal(height=0)
    checkpoint = make_checkpoint(proposal, votes=None)
    target = checkpoint_target(checkpoint)
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )

    for voter in committee.member_ids[:3]:
        result = engine.submit_vote(
            make_vote(crypto_env, voter, 0, "checkpoint", target),
            checkpoint=checkpoint,
        )
        assert result.accepted is False
        assert result.counted is False
        assert result.event is None

    assert target not in engine._view.checkpoints
    state = engine.state(0, "checkpoint", target)
    assert state.valid_votes == 0
    assert state.finalized is False
    assert engine.drain_events() == []


@pytest.mark.parametrize("entry", ["propose", "submit"])
@pytest.mark.parametrize(
    "case",
    [
        "height",
        "round",
        "target",
        "nonmember",
        "foreign-key",
        "signature",
        "duplicate",
    ],
)
def test_checkpoint_rejects_invalid_embedded_votes_at_both_entries(
    crypto_env, entry, case
):
    backend, _ = crypto_env
    committee = make_committee()
    members = list(committee.member_ids)
    proposal = make_proposal(height=0)
    base = make_checkpoint(proposal)
    target = checkpoint_target(base)
    embedded_voter = members[1]
    valid_embedded = make_vote(
        crypto_env, embedded_voter, 0, "checkpoint", target
    )

    if case == "height":
        votes = (
            make_vote(crypto_env, embedded_voter, 1, "checkpoint", target),
        )
    elif case == "round":
        votes = (
            make_vote(crypto_env, embedded_voter, 0, "prepare", target),
        )
    elif case == "target":
        votes = (
            make_vote(
                crypto_env, embedded_voter, 0, "checkpoint", b"\x99" * 32
            ),
        )
    elif case == "nonmember":
        attacker = make_attacker_keypair(crypto_env)
        votes = (
            sign_vote(
                backend,
                attacker,
                0,
                "checkpoint",
                target,
                "node-not-member",
            ),
        )
    elif case == "foreign-key":
        attacker = make_attacker_keypair(crypto_env)
        votes = (
            sign_vote(
                backend,
                attacker,
                0,
                "checkpoint",
                target,
                embedded_voter,
            ),
        )
    elif case == "signature":
        votes = (
            replace(
                valid_embedded,
                signature=bytes([valid_embedded.signature[0] ^ 1])
                + valid_embedded.signature[1:],
            ),
        )
    else:
        votes = (valid_embedded, valid_embedded)

    checkpoint = make_checkpoint(proposal, votes=votes)
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )

    if entry == "propose":
        with pytest.raises(ValueError):
            engine.propose_checkpoint(checkpoint)
    else:
        result = engine.submit_vote(
            make_vote(crypto_env, members[0], 0, "checkpoint", target),
            checkpoint=checkpoint,
        )
        assert result.accepted is False
        assert result.counted is False
        assert result.event is None

    assert target not in engine._view.checkpoints
    state = engine.state(0, "checkpoint", target)
    assert state.valid_votes == 0
    assert state.finalized is False
    assert engine.drain_events() == []


def test_checkpoint_with_valid_embedded_votes_is_accepted_and_finalizable(
    crypto_env,
):
    backend, _ = crypto_env
    committee = make_committee()
    members = list(committee.member_ids)
    proposal = make_proposal(height=0)
    base = make_checkpoint(proposal)
    target = checkpoint_target(base)
    embedded = make_vote(crypto_env, members[0], 0, "checkpoint", target)
    checkpoint = make_checkpoint(proposal, votes=(embedded,))
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )

    assert engine.propose_checkpoint(checkpoint) == target
    state = engine.state(0, "checkpoint", target)
    assert state.valid_votes == 1
    assert engine._view.locks.get(("checkpoint", members[0])) == target

    for voter, expected_count in zip(members[1:], (2, 3, 4)):
        result = engine.submit_vote(
            make_vote(crypto_env, voter, 0, "checkpoint", target)
        )
        assert result.accepted and result.counted
        assert engine.state(0, "checkpoint", target).valid_votes == expected_count

    state = engine.state(0, "checkpoint", target)
    assert state.valid_votes == 4
    assert state.finalized is True
    assert engine.drain_events() == ["CHECKPOINT_FINALIZED"]

    duplicate = engine.submit_vote(
        make_vote(crypto_env, members[0], 0, "checkpoint", target)
    )
    assert duplicate.accepted is True
    assert duplicate.counted is False
    assert duplicate.event is None
    assert engine.state(0, "checkpoint", target).valid_votes == 4
    assert engine.drain_events() == []


def test_embedded_vote_then_conflicting_external_vote_is_fraud(crypto_env):
    backend, _ = crypto_env
    committee = make_committee()
    voter = committee.member_ids[0]
    proposal_a = make_proposal(height=0, timestamp=101)
    proposal_b = make_proposal(height=0, timestamp=102)
    checkpoint_a, target_a = checkpoint_with_votes(
        crypto_env, proposal_a, (voter,)
    )
    checkpoint_b = make_checkpoint(proposal_b)
    target_b = checkpoint_target(checkpoint_b)
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )

    assert engine.propose_checkpoint(checkpoint_a) == target_a
    result = engine.submit_vote(
        make_vote(crypto_env, voter, 0, "checkpoint", target_b),
        checkpoint=checkpoint_b,
    )

    assert result.accepted is False
    assert result.counted is False
    assert result.event == "FRAUD_DETECTED"
    assert result.state.equivocators == (voter,)
    assert engine.state(0, "checkpoint", target_a).valid_votes == 1
    assert engine.state(0, "checkpoint", target_b).valid_votes == 0
    assert target_b not in engine._view.checkpoints
    assert engine._view.locks[("checkpoint", voter)] == target_a
    assert engine.drain_events() == ["FRAUD_DETECTED"]


def test_external_vote_then_conflicting_embedded_vote_is_fraud(crypto_env):
    backend, _ = crypto_env
    committee = make_committee()
    voter = committee.member_ids[0]
    proposal_a = make_proposal(height=0, timestamp=111)
    proposal_b = make_proposal(height=0, timestamp=112)
    checkpoint_a = make_checkpoint(proposal_a)
    target_a = checkpoint_target(checkpoint_a)
    checkpoint_b, target_b = checkpoint_with_votes(
        crypto_env, proposal_b, (voter,)
    )
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )

    assert engine.propose_checkpoint(checkpoint_a) == target_a
    assert engine.submit_vote(
        make_vote(crypto_env, voter, 0, "checkpoint", target_a)
    ).counted
    with pytest.raises(consensus_module.EquivocationError) as caught:
        engine.propose_checkpoint(checkpoint_b)

    assert caught.value.code == "FRAUD_DETECTED"
    assert caught.value.voter_id == voter
    assert target_b not in engine._view.checkpoints
    assert engine.state(0, "checkpoint", target_a).valid_votes == 1
    assert engine.state(0, "checkpoint", target_b).valid_votes == 0
    assert engine._view.locks[("checkpoint", voter)] == target_a
    assert engine.drain_events() == ["FRAUD_DETECTED"]


@pytest.mark.parametrize("order", ["embedded-first", "external-first"])
def test_same_target_is_idempotent_across_embedded_and_external_paths(
    crypto_env, order
):
    backend, _ = crypto_env
    committee = make_committee()
    members = list(committee.member_ids)
    proposal = make_proposal(height=0)
    checkpoint, target = checkpoint_with_votes(
        crypto_env, proposal, members[:3]
    )
    empty_checkpoint = make_checkpoint(proposal)
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )

    if order == "embedded-first":
        assert engine.propose_checkpoint(checkpoint) == target
        assert engine.state(0, "checkpoint", target).valid_votes == 3
        assert engine.drain_events() == ["CHECKPOINT_FINALIZED"]
    else:
        assert engine.propose_checkpoint(empty_checkpoint) == target
        for voter in members[:3]:
            assert engine.submit_vote(
                make_vote(crypto_env, voter, 0, "checkpoint", target)
            ).counted
        assert engine.drain_events() == ["CHECKPOINT_FINALIZED"]
        assert engine.propose_checkpoint(checkpoint) == target

    duplicate = engine.submit_vote(
        make_vote(crypto_env, members[0], 0, "checkpoint", target)
    )
    assert duplicate.accepted is True
    assert duplicate.counted is False
    assert duplicate.event is None
    assert engine.state(0, "checkpoint", target).valid_votes == 3
    assert engine.state(0, "checkpoint", target).finalized is True
    assert engine.drain_events() == []


@pytest.mark.parametrize("entry", ["propose", "submit"])
@pytest.mark.parametrize("order", ["embedded-first", "external-first"])
def test_mixed_embedded_and_external_quorum_has_no_double_counting(
    crypto_env, entry, order
):
    backend, _ = crypto_env
    committee = make_committee()
    members = list(committee.member_ids)
    proposal = make_proposal(height=0)
    checkpoint, target = checkpoint_with_votes(
        crypto_env, proposal, members[:2]
    )
    empty_checkpoint = make_checkpoint(proposal)
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )
    external_third = make_vote(
        crypto_env, members[2], 0, "checkpoint", target
    )

    if entry == "propose" and order == "embedded-first":
        assert engine.propose_checkpoint(checkpoint) == target
        assert engine.state(0, "checkpoint", target).valid_votes == 2
        result = engine.submit_vote(external_third)
        assert result.counted is True
    elif entry == "propose":
        assert engine.propose_checkpoint(empty_checkpoint) == target
        assert engine.submit_vote(external_third).counted is True
        assert engine.propose_checkpoint(checkpoint) == target
        result = engine.submit_vote(external_third)
        assert result.counted is False
    elif order == "embedded-first":
        external_first = make_vote(
            crypto_env, members[0], 0, "checkpoint", target
        )
        result = engine.submit_vote(external_first, checkpoint=checkpoint)
        assert result.counted is False
        assert engine.state(0, "checkpoint", target).valid_votes == 2
        result = engine.submit_vote(external_third)
        assert result.counted is True
    else:
        assert engine.propose_checkpoint(empty_checkpoint) == target
        assert engine.submit_vote(external_third).counted is True
        result = engine.submit_vote(external_third, checkpoint=checkpoint)
        assert result.counted is False

    state = engine.state(0, "checkpoint", target)
    assert state.valid_votes == 3
    assert state.finalized is True
    assert engine.drain_events() == ["CHECKPOINT_FINALIZED"]

    fourth_identical = engine.submit_vote(
        make_vote(crypto_env, members[0], 0, "checkpoint", target)
    )
    assert fourth_identical.accepted is True
    assert fourth_identical.counted is False
    assert fourth_identical.event is None
    assert engine.state(0, "checkpoint", target).valid_votes == 3
    assert engine.drain_events() == []


@pytest.mark.parametrize("entry", ["propose", "submit"])
def test_finalized_checkpoint_rejects_another_target_without_mutation(
    crypto_env, entry
):
    backend, _ = crypto_env
    committee = make_committee()
    members = list(committee.member_ids)
    proposal_a = make_proposal(height=0, timestamp=121)
    proposal_b = make_proposal(height=0, timestamp=122)
    checkpoint_a = make_checkpoint(proposal_a)
    target_a = checkpoint_target(checkpoint_a)
    checkpoint_b, target_b = checkpoint_with_votes(
        crypto_env, proposal_b, (members[3],)
    )
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )

    assert engine.propose_checkpoint(checkpoint_a) == target_a
    for voter in members[:3]:
        assert engine.submit_vote(
            make_vote(crypto_env, voter, 0, "checkpoint", target_a)
        ).counted
    assert engine.drain_events() == ["CHECKPOINT_FINALIZED"]
    checkpoints_before = dict(engine._view.checkpoints)
    locks_before = dict(engine._view.locks)
    votes_before = {
        key: dict(value) for key, value in engine._view.votes.items()
    }

    if entry == "propose":
        with pytest.raises(ValueError):
            engine.propose_checkpoint(checkpoint_b)
    else:
        result = engine.submit_vote(
            make_vote(crypto_env, members[3], 0, "checkpoint", target_b),
            checkpoint=checkpoint_b,
        )
        assert result.accepted is False
        assert result.counted is False
        assert result.event is None

    assert engine._view.checkpoints == checkpoints_before
    assert engine._view.locks == locks_before
    assert engine._view.votes == votes_before
    assert target_b not in engine._view.checkpoints
    assert engine.state(0, "checkpoint", target_a).valid_votes == 3
    assert engine.state(0, "checkpoint", target_a).finalized is True
    assert engine.state(0, "checkpoint", target_b).valid_votes == 0
    assert engine.drain_events() == []


@pytest.mark.parametrize("case", ["foreign-key", "signature", "target"])
def test_invalid_external_vote_does_not_partially_register_embedded_votes(
    crypto_env, case
):
    backend, _ = crypto_env
    committee = make_committee()
    members = list(committee.member_ids)
    proposal = make_proposal(height=0)
    checkpoint, target = checkpoint_with_votes(
        crypto_env, proposal, (members[0],)
    )
    external = make_vote(crypto_env, members[1], 0, "checkpoint", target)
    if case == "foreign-key":
        external = sign_vote(
            backend,
            make_attacker_keypair(crypto_env),
            0,
            "checkpoint",
            target,
            members[1],
        )
    elif case == "signature":
        external = replace(
            external,
            signature=bytes([external.signature[0] ^ 1])
            + external.signature[1:],
        )
    else:
        external = make_vote(
            crypto_env, members[1], 0, "checkpoint", b"\x88" * 32
        )
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )

    result = engine.submit_vote(external, checkpoint=checkpoint)

    assert result.accepted is False
    assert result.counted is False
    assert result.event is None
    assert target not in engine._view.checkpoints
    assert engine.state(0, "checkpoint", target).valid_votes == 0
    assert engine._view.locks == {}
    assert engine._view.votes == {}
    assert engine.drain_events() == []


def test_submit_checkpoint_embedded_votes_are_rolled_back_on_error(
    crypto_env, monkeypatch
):
    backend, _ = crypto_env
    committee = make_committee()
    members = list(committee.member_ids)
    proposal = make_proposal(height=0)
    checkpoint, target = checkpoint_with_votes(
        crypto_env, proposal, (members[0],)
    )
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )
    original_round_state = engine._round_state

    def failing_round_state(view, round_name, target_hash):
        if round_name == "checkpoint" and target_hash == target:
            raise RuntimeError("panne après votes embarqués")
        return original_round_state(view, round_name, target_hash)

    monkeypatch.setattr(engine, "_round_state", failing_round_state)
    with pytest.raises(RuntimeError, match="panne après votes embarqués"):
        engine.submit_vote(
            make_vote(crypto_env, members[1], 0, "checkpoint", target),
            checkpoint=checkpoint,
        )
    monkeypatch.setattr(engine, "_round_state", original_round_state)

    assert target not in engine._view.checkpoints
    assert engine.state(0, "checkpoint", target).valid_votes == 0
    assert engine._view.locks == {}
    assert engine._view.votes == {}
    assert engine.drain_events() == []


@pytest.mark.parametrize("entry", ["propose", "submit"])
def test_finalized_a_rejects_previously_memorized_empty_b(
    crypto_env, entry
):
    backend, _ = crypto_env
    committee = make_committee()
    members = list(committee.member_ids)
    proposal_a = make_proposal(height=0, timestamp=131)
    proposal_b = make_proposal(height=0, timestamp=132)
    checkpoint_a = make_checkpoint(proposal_a)
    checkpoint_b = make_checkpoint(proposal_b)
    target_a = checkpoint_target(checkpoint_a)
    target_b = checkpoint_target(checkpoint_b)
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )

    assert engine.propose_checkpoint(checkpoint_a) == target_a
    assert engine.propose_checkpoint(checkpoint_b) == target_b
    for voter in members[:3]:
        assert engine.submit_vote(
            make_vote(crypto_env, voter, 0, "checkpoint", target_a)
        ).counted
    assert engine.drain_events() == ["CHECKPOINT_FINALIZED"]
    checkpoints_before = dict(engine._view.checkpoints)
    locks_before = dict(engine._view.locks)
    votes_before = {
        key: dict(value) for key, value in engine._view.votes.items()
    }

    if entry == "propose":
        with pytest.raises(ValueError):
            engine.propose_checkpoint(checkpoint_b)
    else:
        result = engine.submit_vote(
            make_vote(crypto_env, members[3], 0, "checkpoint", target_b),
            checkpoint=checkpoint_b,
        )
        assert result.accepted is False
        assert result.counted is False
        assert result.event is None

    assert engine._view.checkpoints == checkpoints_before
    assert engine._view.locks == locks_before
    assert engine._view.votes == votes_before
    assert engine.state(0, "checkpoint", target_b).valid_votes == 0
    assert engine.drain_events() == []


@pytest.mark.parametrize("entry", ["propose", "submit"])
def test_finality_guard_precedes_voter_conflict_for_b(crypto_env, entry):
    backend, _ = crypto_env
    committee = make_committee()
    members = list(committee.member_ids)
    voter = members[0]
    proposal_a = make_proposal(height=0, timestamp=141)
    proposal_b = make_proposal(height=0, timestamp=142)
    checkpoint_a = make_checkpoint(proposal_a)
    checkpoint_b = make_checkpoint(proposal_b)
    target_a = checkpoint_target(checkpoint_a)
    target_b = checkpoint_target(checkpoint_b)
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )

    assert engine.propose_checkpoint(checkpoint_a) == target_a
    assert engine.propose_checkpoint(checkpoint_b) == target_b
    for member in members[:3]:
        assert engine.submit_vote(
            make_vote(crypto_env, member, 0, "checkpoint", target_a)
        ).counted
    assert engine.drain_events() == ["CHECKPOINT_FINALIZED"]
    checkpoint_b_conflict, _ = checkpoint_with_votes(
        crypto_env, proposal_b, (voter,)
    )
    checkpoints_before = dict(engine._view.checkpoints)
    locks_before = dict(engine._view.locks)
    votes_before = {
        key: dict(value) for key, value in engine._view.votes.items()
    }

    if entry == "propose":
        with pytest.raises(ValueError) as caught:
            engine.propose_checkpoint(checkpoint_b_conflict)
        assert not isinstance(caught.value, consensus_module.EquivocationError)
    else:
        result = engine.submit_vote(
            make_vote(crypto_env, voter, 0, "checkpoint", target_b),
            checkpoint=checkpoint_b_conflict,
        )
        assert result.accepted is False
        assert result.counted is False
        assert result.event is None

    assert engine._view.checkpoints == checkpoints_before
    assert engine._view.locks == locks_before
    assert engine._view.votes == votes_before
    assert engine.state(0, "checkpoint", target_a).equivocators == ()
    assert engine.state(0, "checkpoint", target_b).equivocators == ()
    assert engine.drain_events() == []


def test_finalized_a_duplicate_remains_idempotent(crypto_env):
    backend, _ = crypto_env
    committee = make_committee()
    members = list(committee.member_ids)
    proposal = make_proposal(height=0)
    checkpoint = make_checkpoint(proposal)
    target = checkpoint_target(checkpoint)
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )

    assert engine.propose_checkpoint(checkpoint) == target
    for voter in members[:3]:
        assert engine.submit_vote(
            make_vote(crypto_env, voter, 0, "checkpoint", target)
        ).counted
    assert engine.drain_events() == ["CHECKPOINT_FINALIZED"]
    before = engine.state(0, "checkpoint", target)

    duplicate = engine.submit_vote(
        make_vote(crypto_env, members[0], 0, "checkpoint", target)
    )

    assert duplicate.accepted is True
    assert duplicate.counted is False
    assert duplicate.event is None
    assert engine.state(0, "checkpoint", target) == before
    assert engine.drain_events() == []


@pytest.mark.parametrize("case", MALFORMED_VOTE_CASES)
def test_malformed_external_vote_types_return_safe_rejection(crypto_env, case):
    backend, _ = crypto_env
    committee = make_committee()
    voter = committee.member_ids[0]
    proposal = make_proposal(height=0)
    checkpoint = make_checkpoint(proposal)
    target = checkpoint_target(checkpoint)
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )
    assert engine.propose_checkpoint(checkpoint) == target
    malformed = make_malformed_vote(crypto_env, voter, target, case)
    checkpoints_before = dict(engine._view.checkpoints)
    locks_before = dict(engine._view.locks)
    votes_before = {
        key: dict(value) for key, value in engine._view.votes.items()
    }

    result = engine.submit_vote(malformed, checkpoint=checkpoint)

    assert isinstance(result, VoteResult)
    assert result.accepted is False
    assert result.counted is False
    assert result.event is None
    assert result.state.round == "prepare"
    expected_target = (
        malformed.target_hash
        if type(malformed) is Vote
        and type(malformed.target_hash) is bytes
        and len(malformed.target_hash) == 32
        else b"\x00" * 32
    )
    assert result.state.target_hash == expected_target
    assert engine._view.checkpoints == checkpoints_before
    assert engine._view.locks == locks_before
    assert engine._view.votes == votes_before
    assert engine.drain_events() == []


@pytest.mark.parametrize("entry", ["propose", "submit"])
@pytest.mark.parametrize("case", MALFORMED_VOTE_CASES)
def test_malformed_embedded_vote_types_are_rejected_without_mutation(
    crypto_env, entry, case
):
    backend, _ = crypto_env
    committee = make_committee()
    members = list(committee.member_ids)
    proposal = make_proposal(height=0)
    base = make_checkpoint(proposal)
    target = checkpoint_target(base)
    malformed = make_malformed_vote(crypto_env, members[1], target, case)
    checkpoint = make_checkpoint(proposal, votes=(malformed,))
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )

    if entry == "propose":
        with pytest.raises(ValueError):
            engine.propose_checkpoint(checkpoint)
    else:
        result = engine.submit_vote(
            make_vote(crypto_env, members[0], 0, "checkpoint", target),
            checkpoint=checkpoint,
        )
        assert result.accepted is False
        assert result.counted is False
        assert result.event is None

    assert target not in engine._view.checkpoints
    assert engine._view.locks == {}
    assert engine._view.votes == {}
    assert engine.state(0, "checkpoint", target).valid_votes == 0
    assert engine.drain_events() == []


@pytest.mark.parametrize("bad_quorum", [3.0, True])
def test_engine_rejects_non_integer_quorum_even_when_numerically_equal(
    crypto_env, bad_quorum
):
    backend, _ = crypto_env
    committee = replace(make_committee(), quorum=bad_quorum)
    with pytest.raises((TypeError, ValueError)):
        ConsensusEngine(
            committee,
            backend,
            member_keys=make_member_keys(crypto_env),
        )


def test_submit_vote_unknown_round_rejection_state_is_prepare(crypto_env):
    backend, keypairs = crypto_env
    committee = make_committee()
    proposal = make_proposal(height=0)
    target = compute_block_hash(proposal)
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )
    engine.propose(committee.proposer_id, proposal)
    voter = committee.member_ids[0]
    bogus = Vote(
        height=0,
        round="bogus",  # type: ignore[arg-type]
        target_hash=target,
        voter_id=voter,
        public_key=keypairs[voter].public_key,
        signature=b"\x00" * 3309,
    )

    result = engine.submit_vote(bogus)
    assert result.accepted is False
    assert result.counted is False
    assert result.reason == "tour de vote invalide"
    assert result.state.round == "prepare"
    assert engine.state(0, "prepare", target).valid_votes == 0
    assert engine.drain_events() == []
    with pytest.raises(ValueError):
        engine.state(0, "bogus", target)


def test_checkpoint_foreign_key_is_simple_rejection_without_quorum_or_fraud(
    crypto_env,
):
    backend, _ = crypto_env
    committee = make_committee()
    proposal = make_proposal(height=0)
    checkpoint = make_checkpoint(proposal)
    target = checkpoint_target(checkpoint)
    engine = ConsensusEngine(
        committee, backend, member_keys=make_member_keys(crypto_env)
    )
    assert engine.propose_checkpoint(checkpoint) == target
    attacker = make_attacker_keypair(crypto_env)

    for voter_id in committee.member_ids:
        forged = sign_vote(
            backend, attacker, 0, "checkpoint", target, voter_id
        )
        result = engine.submit_vote(forged)
        assert result.accepted is False
        assert result.counted is False
        assert result.event is None
        assert result.state.equivocators == ()
        assert engine.state(0, "checkpoint", target).valid_votes == 0
    assert engine.drain_events() == []

    # Le checkpoint vide valide reste finalisable par des votes honnêtes.
    for voter in committee.member_ids[:3]:
        assert engine.submit_vote(
            make_vote(crypto_env, voter, 0, "checkpoint", target)
        ).counted
    assert engine.state(0, "checkpoint", target).finalized is True
    assert engine.drain_events() == ["CHECKPOINT_FINALIZED"]


# --- Correctif A/1 / I3 : cohérence state root dans les deux ordres ----------


def make_state_root_mismatch_checkpoint(crypto_env, proposal, voters):
    checkpoint = replace(
        make_checkpoint(proposal), state_root=b"\x88" * 32
    )
    target = checkpoint_target(checkpoint)
    votes = tuple(
        make_vote(crypto_env, voter, 0, "checkpoint", target)
        for voter in voters
    )
    return replace(checkpoint, votes=votes), target


@pytest.mark.parametrize("order", ["proposal-first", "checkpoint-first"])
def test_a1_i3_state_root_mismatch_is_rejected_in_both_orders_without_mutation(
    crypto_env, tmp_path, order
):
    backend, _ = crypto_env
    committee = make_committee()
    proposal = make_proposal(height=0)
    proposal_hash = compute_block_hash(proposal)
    checkpoint, checkpoint_hash = make_state_root_mismatch_checkpoint(
        crypto_env, proposal, committee.member_ids[: committee.quorum]
    )
    assert checkpoint.block_hash == proposal_hash
    assert checkpoint.state_root != proposal.header.state_root
    with ActiveNodeStorage(tmp_path / "node.db") as storage:
        engine = ConsensusEngine(
            committee,
            backend,
            storage,
            member_keys=make_member_keys(crypto_env),
        )
        if order == "proposal-first":
            assert engine.propose(committee.proposer_id, proposal) == proposal_hash
        else:
            assert engine.propose_checkpoint(checkpoint) == checkpoint_hash
        engine.drain_events()
        before = engine._capture_state(engine._view)
        events_before = list(engine._events)

        with pytest.raises(ValueError, match="state_root"):
            if order == "proposal-first":
                engine.propose_checkpoint(checkpoint)
            else:
                engine.propose(committee.proposer_id, proposal)

        assert engine._capture_state(engine._view) == before
        assert engine._events == events_before
        if order == "proposal-first":
            assert checkpoint_hash not in engine._view.checkpoints
            assert proposal_hash in engine._view.proposals
        else:
            assert proposal_hash not in engine._view.proposals
            assert checkpoint_hash in engine._view.checkpoints
        assert not storage.has_block(0)
        assert engine.drain_events() == []
        assert "BLOCK_FINALIZED" not in events_before


def test_a1_i3_final_commit_rechecks_state_root_and_rolls_back_everything(
    crypto_env, tmp_path
):
    backend, _ = crypto_env
    committee = make_committee()
    members = list(committee.member_ids)
    proposal = make_proposal(height=0)
    proposal_hash = compute_block_hash(proposal)
    checkpoint, checkpoint_hash = make_state_root_mismatch_checkpoint(
        crypto_env, proposal, members[: committee.quorum]
    )
    with ActiveNodeStorage(tmp_path / "node.db") as storage:
        engine = ConsensusEngine(
            committee,
            backend,
            storage,
            member_keys=make_member_keys(crypto_env),
        )
        engine.propose(committee.proposer_id, proposal)
        for voter in members[: committee.quorum]:
            assert engine.submit_vote(
                make_vote(crypto_env, voter, 0, "prepare", proposal_hash)
            ).accepted
        # Injection directe pour tester la garde de défense en profondeur de
        # _append_finalized_block, indépendamment des gardes des entrées publiques.
        engine._view.checkpoints[checkpoint_hash] = checkpoint
        engine._view.checkpoint_finalized_target = checkpoint_hash
        for voter in members[: committee.quorum - 1]:
            assert engine.submit_vote(
                make_vote(crypto_env, voter, 0, "commit", proposal_hash)
            ).accepted
        engine.drain_events()
        before = engine._capture_state(engine._view)
        events_before = list(engine._events)

        with pytest.raises(ValueError, match="state_root"):
            engine.submit_vote(
                make_vote(
                    crypto_env,
                    members[committee.quorum - 1],
                    0,
                    "commit",
                    proposal_hash,
                )
            )

        assert engine._capture_state(engine._view) == before
        assert engine._events == events_before
        assert not storage.has_block(0)
        assert engine.drain_events() == []
        assert "BLOCK_FINALIZED" not in events_before
