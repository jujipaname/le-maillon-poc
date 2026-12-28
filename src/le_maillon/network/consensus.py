"""Moteur de consensus BFT simplifié à deux tours (prepare/commit)."""

from __future__ import annotations

import hmac
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace

from le_maillon.crypto.base import KeyPair, SignatureBackend
from le_maillon.crypto.hashing import HASH_BYTES
from le_maillon.domain.models import (
    PUBLIC_KEY_BYTES,
    SIGNATURE_BYTES,
    Block,
    BlockHeader,
    BlockProposal,
    Checkpoint,
    Committee,
    LedgerState,
    PruneResult,
    RoundState,
    Vote,
)
from le_maillon.domain.serialization import (
    encode_fixed_bytes,
    encode_str,
    encode_u32,
)
from le_maillon.network.committee import (
    MAX_NODE_COUNT,
    MIN_NODE_COUNT,
    required_quorum,
    select_committee,
)
from le_maillon.storage.active_node import ActiveNodeStorage
from le_maillon.util.ids import (
    compute_block_hash,
    compute_checkpoint_target_hash,
)

VOTE_SIGNING_DOMAIN = "le-maillon:vote-signing:v1"
VALID_ROUNDS = ("prepare", "commit", "checkpoint")


def vote_signing_payload(vote: Vote) -> bytes:
    """Payload canonique signé par un vote, signature exclue."""
    if not isinstance(vote, Vote):
        raise ValueError("Vote attendu")
    return b"".join(
        [
            encode_str(VOTE_SIGNING_DOMAIN),
            encode_u32(vote.height),
            encode_str(vote.round),
            encode_fixed_bytes(vote.target_hash, HASH_BYTES),
            encode_str(vote.voter_id),
            encode_fixed_bytes(vote.public_key, PUBLIC_KEY_BYTES),
        ]
    )


def sign_vote(
    backend: SignatureBackend,
    keypair: KeyPair,
    height: int,
    round: str,
    target_hash: bytes,
    voter_id: str,
) -> Vote:
    """Signe le payload canonique d'un vote avec la clé du votant."""
    if round not in VALID_ROUNDS:
        raise ValueError("tour de vote invalide")
    unsigned = Vote(
        height=height,
        round=round,  # type: ignore[arg-type]
        target_hash=target_hash,
        voter_id=voter_id,
        public_key=keypair.public_key,
        signature=b"\x00" * SIGNATURE_BYTES,
    )
    payload = vote_signing_payload(unsigned)
    signature = backend.sign(keypair, payload)
    return Vote(
        height=height,
        round=round,  # type: ignore[arg-type]
        target_hash=target_hash,
        voter_id=voter_id,
        public_key=keypair.public_key,
        signature=signature,
    )


@dataclass(frozen=True)
class VoteResult:
    accepted: bool
    counted: bool
    event: str | None
    reason: str | None
    state: RoundState


class ConsensusConflictError(ValueError):
    """Conflit de votes, de quorum ou d'état stagé du consensus."""


class EquivocationError(ValueError):
    """Double signature d'un même votant sur deux cibles checkpoint."""

    code = "FRAUD_DETECTED"

    def __init__(
        self, voter_id: str, target_hash: bytes | None = None
    ) -> None:
        self.voter_id = voter_id
        self.target_hash = target_hash
        super().__init__(f"équivocation détectée pour le votant {voter_id!r}")


def _validate_vote_fields(vote: object, height: int) -> Vote:
    """Valide les types exacts d'un vote avant toute utilisation métier."""
    if not isinstance(vote, Vote):
        raise ValueError("Vote attendu")
    if type(vote.voter_id) is not str or not vote.voter_id:
        raise ValueError("voter_id de vote invalide")
    if type(vote.height) is not int or vote.height != height:
        raise ValueError("hauteur de vote incorrecte")
    if type(vote.round) is not str or vote.round not in VALID_ROUNDS:
        raise ValueError("tour de vote invalide")
    if (
        type(vote.target_hash) is not bytes
        or len(vote.target_hash) != HASH_BYTES
    ):
        raise ValueError("cible de vote invalide")
    if (
        type(vote.public_key) is not bytes
        or len(vote.public_key) != PUBLIC_KEY_BYTES
    ):
        raise ValueError("clé publique de vote invalide")
    if (
        type(vote.signature) is not bytes
        or len(vote.signature) != SIGNATURE_BYTES
    ):
        raise ValueError("signature de vote invalide")
    return vote


class _HeightState:
    """État figé d'une hauteur : propositions, verrous, votes et finalité."""

    __slots__ = (
        "height",
        "quorum",
        "proposals",
        "proposal_order",
        "checkpoints",
        "locks",
        "votes",
        "prepared_target",
        "finalized_target",
        "checkpoint_finalized_target",
    )

    def __init__(self, height: int, quorum: int) -> None:
        self.height = height
        self.quorum = quorum
        self.proposals: dict[bytes, BlockProposal] = {}
        self.proposal_order: list[bytes] = []
        self.checkpoints: dict[bytes, Checkpoint] = {}
        self.locks: dict[tuple[str, str], bytes] = {}
        self.votes: dict[tuple[str, bytes], dict[str, Vote]] = {}
        self.prepared_target: bytes | None = None
        self.finalized_target: bytes | None = None
        self.checkpoint_finalized_target: bytes | None = None


@dataclass
class _StateSnapshot:
    locks: dict[tuple[str, str], bytes]
    votes: dict[tuple[str, bytes], dict[str, Vote]]
    proposals: dict[bytes, BlockProposal]
    proposal_order: list[bytes]
    checkpoints: dict[bytes, Checkpoint]
    prepared_target: bytes | None
    finalized_target: bytes | None
    checkpoint_finalized_target: bytes | None
    events_len: int
    equivocators: dict[int, set[str]]


@dataclass
class _EngineSnapshot:
    committee: Committee
    views: dict[int, _HeightState]
    height: int
    state: _StateSnapshot


def _validate_committee(committee: Committee) -> None:
    if not isinstance(committee, Committee):
        raise ValueError("Committee attendu")
    member_ids = committee.member_ids
    if not isinstance(member_ids, tuple) or not all(
        isinstance(member_id, str) and member_id for member_id in member_ids
    ):
        raise ValueError(
            "member_ids doit être un tuple d'identifiants non vides"
        )
    if not MIN_NODE_COUNT <= len(member_ids) <= MAX_NODE_COUNT:
        raise ValueError(
            f"le comité doit contenir entre {MIN_NODE_COUNT} et "
            f"{MAX_NODE_COUNT} membres"
        )
    if len(set(member_ids)) != len(member_ids):
        raise ValueError("member_ids doit être unique")
    if (
        not isinstance(committee.proposer_id, str)
        or committee.proposer_id not in member_ids
    ):
        raise ValueError("proposer_id doit être membre du comité")
    height = committee.height
    if (
        isinstance(height, bool)
        or not isinstance(height, int)
        or not 0 <= height <= 2**32 - 1
    ):
        raise ValueError("height doit être un entier u32")
    if isinstance(committee.seed, bool) or not isinstance(committee.seed, int):
        raise ValueError("seed doit être un entier")
    if type(committee.quorum) is not int or committee.quorum != required_quorum(
        len(member_ids)
    ):
        raise ValueError("quorum invalide pour la taille du comité")


class ConsensusEngine:
    """Machine à états consensus : verrouillage par voter, quorum et fraude."""

    def __init__(
        self,
        committee: Committee,
        backend: SignatureBackend,
        storage: ActiveNodeStorage | None = None,
        *,
        member_keys: Mapping[str, bytes],
        node_ids: Iterable[str] | None = None,
        requested_size: int | None = None,
        block_state_provider: Callable[[Block], LedgerState] | None = None,
    ) -> None:
        _validate_committee(committee)
        if not isinstance(member_keys, Mapping):
            raise ValueError("member_keys doit être un mapping")
        if node_ids is None:
            resolved_node_ids = committee.member_ids
        else:
            if isinstance(node_ids, (str, bytes)):
                raise ValueError(
                    "node_ids doit être une collection d'identifiants"
                )
            try:
                resolved_node_ids = tuple(node_ids)
            except TypeError as exc:
                raise ValueError("node_ids doit être itérable") from exc
            if not all(
                isinstance(node_id, str) and node_id
                for node_id in resolved_node_ids
            ):
                raise ValueError(
                    "chaque node_id doit être une chaîne non vide"
                )
            if len(set(resolved_node_ids)) != len(resolved_node_ids):
                raise ValueError(
                    "node_ids doit contenir des identifiants uniques"
                )
            if not MIN_NODE_COUNT <= len(resolved_node_ids) <= MAX_NODE_COUNT:
                raise ValueError(
                    f"il faut entre {MIN_NODE_COUNT} et {MAX_NODE_COUNT} "
                    "identifiants uniques"
                )
            if not set(committee.member_ids).issubset(resolved_node_ids):
                raise ValueError("le comité doit être inclus dans node_ids")
        if requested_size is None:
            resolved_requested_size = len(committee.member_ids)
        else:
            if isinstance(requested_size, bool) or not isinstance(
                requested_size, int
            ):
                raise ValueError("requested_size doit être un entier")
            if requested_size < MIN_NODE_COUNT:
                raise ValueError(
                    f"requested_size doit être au moins {MIN_NODE_COUNT}"
                )
            resolved_requested_size = requested_size
        registry = dict(member_keys)
        if set(registry) != set(resolved_node_ids):
            raise ValueError(
                "member_keys doit fournir exactement une clé par node_id"
            )
        for node_id, public_key in registry.items():
            if (
                type(public_key) is not bytes
                or len(public_key) != PUBLIC_KEY_BYTES
            ):
                raise ValueError(
                    f"clé publique invalide pour l'identité {node_id!r}"
                )
        if len(set(registry.values())) != len(registry):
            raise ValueError(
                "chaque identité doit avoir une clé publique distincte"
            )
        self.committee = committee
        self._backend = backend
        self._storage = storage
        self._block_state_provider = block_state_provider
        self._member_keys = registry
        self._node_ids = resolved_node_ids
        self._requested_size = resolved_requested_size
        self._views: dict[int, _HeightState] = {
            committee.height: _HeightState(committee.height, committee.quorum)
        }
        self._equivocators_by_height: dict[int, set[str]] = {}
        self._events: list[str] = []
        register_committee = getattr(self._storage, "register_committee", None)
        if callable(register_committee):
            register_committee(committee)

    @property
    def _view(self) -> _HeightState:
        return self._views[self.committee.height]

    def _round_state(
        self,
        view: _HeightState,
        round_name: str,
        target_hash: bytes,
    ) -> RoundState:
        votes = view.votes.get((round_name, target_hash), {})
        if round_name == "checkpoint":
            prepared = (
                view.checkpoint_finalized_target is not None
                and view.checkpoint_finalized_target == target_hash
            )
            finalized = (
                view.checkpoint_finalized_target is not None
                and view.checkpoint_finalized_target == target_hash
            )
        else:
            prepared = (
                view.prepared_target is not None
                and target_hash == view.prepared_target
            )
            finalized = (
                view.finalized_target is not None
                and target_hash == view.finalized_target
            )
        return RoundState(
            height=view.height,
            round=round_name,  # type: ignore[arg-type]
            target_hash=target_hash,
            valid_votes=len(votes),
            quorum=view.quorum,
            prepared=prepared,
            finalized=finalized,
            equivocators=tuple(
                sorted(self._equivocators_by_height.get(view.height, ()))
            ),
        )

    def state(self, height: int, round: str, target_hash: bytes) -> RoundState:
        if isinstance(height, bool) or not isinstance(height, int):
            raise ValueError("height doit être un entier")
        if height not in self._views:
            raise ValueError(f"hauteur inconnue: {height!r}")
        if round not in VALID_ROUNDS:
            raise ValueError("tour de vote invalide")
        if type(target_hash) is not bytes or len(target_hash) != HASH_BYTES:
            raise ValueError("cible de vote invalide")
        view = self._views[height]
        return self._round_state(view, round, target_hash)

    def drain_events(self) -> list[str]:
        events = list(self._events)
        self._events.clear()
        return events

    def set_block_state_provider(
        self, provider: Callable[[Block], LedgerState] | None
    ) -> None:
        """Fournit le snapshot forké à persister avec le bloc finalisé."""
        if provider is not None and not callable(provider):
            raise TypeError("block_state_provider doit être callable")
        self._block_state_provider = provider

    def capture_snapshot(self) -> _EngineSnapshot:
        """Capture le moteur pour annuler une finalisation coordonnée."""
        return _EngineSnapshot(
            committee=self.committee,
            views=dict(self._views),
            height=self.committee.height,
            state=self._capture_state(self._view),
        )

    def restore_snapshot(self, snapshot: _EngineSnapshot) -> None:
        view = snapshot.views[snapshot.height]
        self._restore_state(view, snapshot.state)
        self._views.clear()
        self._views.update(snapshot.views)
        self.committee = snapshot.committee

    def propose(self, proposer_id: str, proposal: BlockProposal) -> bytes:
        if not isinstance(proposal, BlockProposal):
            raise ValueError("BlockProposal attendue")
        if proposer_id != self.committee.proposer_id:
            raise ValueError("seul le proposeur du comité peut proposer")
        if not isinstance(proposal.header, BlockHeader):
            raise ValueError("BlockHeader attendu")
        if proposal.header.height != self.committee.height:
            raise ValueError("hauteur de proposition incorrecte")
        view = self._view
        target = compute_block_hash(proposal)
        if view.proposal_order and view.proposal_order[0] != target:
            raise ValueError("proposition concurrente déjà mémorisée")
        for checkpoint in view.checkpoints.values():
            if (
                checkpoint.block_hash == target
                and checkpoint.state_root != proposal.header.state_root
            ):
                raise ValueError(
                    "state_root de la proposition incohérent avec le checkpoint"
                )
        if target not in view.proposals:
            view.proposals[target] = proposal
            view.proposal_order.append(target)
        return target

    def _validate_checkpoint(self, checkpoint: Checkpoint) -> bytes:
        """Valide la structure et les votes embarqués sans muter l'état."""
        if not isinstance(checkpoint, Checkpoint):
            raise ValueError("Checkpoint attendu")
        height = checkpoint.height
        if type(height) is not int or not 0 <= height <= 2**32 - 1:
            raise ValueError("hauteur de checkpoint invalide")
        if height != self.committee.height:
            raise ValueError("hauteur de checkpoint incorrecte")
        if (
            type(checkpoint.block_hash) is not bytes
            or len(checkpoint.block_hash) != HASH_BYTES
            or type(checkpoint.state_root) is not bytes
            or len(checkpoint.state_root) != HASH_BYTES
        ):
            raise ValueError("hashes de checkpoint invalides")
        target = compute_checkpoint_target_hash(
            height,
            checkpoint.block_hash,
            checkpoint.state_root,
        )
        if type(checkpoint.votes) is not tuple:
            raise ValueError("votes de checkpoint doit être un tuple")

        seen_voters: set[str] = set()
        for embedded in checkpoint.votes:
            _validate_vote_fields(embedded, height)
            if embedded.round != "checkpoint":
                raise ValueError("round de vote embarqué incorrect")
            if embedded.target_hash != target:
                raise ValueError("cible de vote embarqué incorrecte")
            voter_id = embedded.voter_id
            if voter_id not in self.committee.member_ids:
                raise ValueError("votant embarqué non membre du comité")
            if voter_id in seen_voters:
                raise ValueError("votant dupliqué dans les votes embarqués")
            seen_voters.add(voter_id)
            expected_key = self._member_keys[voter_id]
            if not hmac.compare_digest(embedded.public_key, expected_key):
                raise ValueError("clé publique de vote embarqué invalide")
            try:
                payload = vote_signing_payload(embedded)
                signature_valid = self._backend.verify(
                    embedded.public_key,
                    payload,
                    embedded.signature,
                )
            except Exception as exc:
                raise ValueError(
                    "signature de vote embarqué invalide"
                ) from exc
            if signature_valid is not True:
                raise ValueError("signature de vote embarqué invalide")
        return target

    def _capture_state(self, view: _HeightState) -> _StateSnapshot:
        return _StateSnapshot(
            locks=dict(view.locks),
            votes={
                key: dict(value) for key, value in view.votes.items()
            },
            proposals=dict(view.proposals),
            proposal_order=list(view.proposal_order),
            checkpoints=dict(view.checkpoints),
            prepared_target=view.prepared_target,
            finalized_target=view.finalized_target,
            checkpoint_finalized_target=view.checkpoint_finalized_target,
            events_len=len(self._events),
            equivocators={
                height: set(voters)
                for height, voters in self._equivocators_by_height.items()
            },
        )

    def _restore_state(
        self, view: _HeightState, snapshot: _StateSnapshot
    ) -> None:
        view.locks.clear()
        view.locks.update(snapshot.locks)
        view.votes.clear()
        view.votes.update(snapshot.votes)
        view.proposals.clear()
        view.proposals.update(snapshot.proposals)
        view.proposal_order.clear()
        view.proposal_order.extend(snapshot.proposal_order)
        view.checkpoints.clear()
        view.checkpoints.update(snapshot.checkpoints)
        view.prepared_target = snapshot.prepared_target
        view.finalized_target = snapshot.finalized_target
        view.checkpoint_finalized_target = snapshot.checkpoint_finalized_target
        del self._events[snapshot.events_len :]
        self._equivocators_by_height.clear()
        self._equivocators_by_height.update(snapshot.equivocators)

    def _checkpoint_conflict(
        self,
        view: _HeightState,
        target: bytes,
        votes: Iterable[Vote],
    ) -> str | None:
        for vote in votes:
            previous_target = view.locks.get(("checkpoint", vote.voter_id))
            if previous_target is not None and previous_target != target:
                return vote.voter_id
        return None

    def _record_checkpoint_fraud(
        self, view: _HeightState, voter_id: str
    ) -> None:
        self._equivocators_by_height.setdefault(view.height, set()).add(
            voter_id
        )
        self._events.append("FRAUD_DETECTED")

    def _register_checkpoint_vote(
        self, view: _HeightState, vote: Vote, target: bytes
    ) -> bool:
        """Enregistre un vote dans le registre commun, une seule fois."""
        lock_key = ("checkpoint", vote.voter_id)
        voters = view.votes.setdefault(("checkpoint", target), {})
        if vote.voter_id in voters:
            view.locks.setdefault(lock_key, target)
            return False
        view.locks[lock_key] = target
        voters[vote.voter_id] = vote
        return True

    def _finalize_checkpoint_if_quorum(
        self, view: _HeightState, target: bytes
    ) -> str | None:
        votes = view.votes.get(("checkpoint", target), {})
        count = len(votes)
        if count >= view.quorum and view.checkpoint_finalized_target is None:
            checkpoint = view.checkpoints.get(target)
            if checkpoint is None:
                raise ValueError("checkpoint inconnu au quorum")
            embedded_order = [vote.voter_id for vote in checkpoint.votes]
            ordered_votes = [
                votes[voter_id]
                for voter_id in embedded_order
                if voter_id in votes
            ]
            ordered_votes.extend(
                vote
                for voter_id, vote in sorted(votes.items())
                if voter_id not in embedded_order
            )
            canonical = replace(checkpoint, votes=tuple(ordered_votes))
            view.checkpoints[target] = canonical
            if self._storage is not None:
                attach_checkpoint = getattr(
                    self._storage, "attach_checkpoint", None
                )
                if callable(attach_checkpoint):
                    # False signifie que le bloc n'est pas encore finalisé ;
                    # _append_finalized_block l'inclura dans ce cas.
                    attach_checkpoint(view.height, canonical)
            view.checkpoint_finalized_target = target
            self._events.append("CHECKPOINT_FINALIZED")
            return "CHECKPOINT_FINALIZED"
        return None

    def propose_checkpoint(self, checkpoint: Checkpoint) -> bytes:
        target = self._validate_checkpoint(checkpoint)
        view = self._view
        embedded_votes = checkpoint.votes
        if (
            view.checkpoint_finalized_target is not None
            and view.checkpoint_finalized_target != target
        ):
            raise ValueError("un autre checkpoint est déjà finalisé")
        proposal = view.proposals.get(checkpoint.block_hash)
        if (
            proposal is not None
            and proposal.header.state_root != checkpoint.state_root
        ):
            raise ValueError(
                "state_root du checkpoint incohérent avec la proposition"
            )
        conflict = self._checkpoint_conflict(view, target, embedded_votes)
        if conflict is not None:
            self._record_checkpoint_fraud(view, conflict)
            raise EquivocationError(conflict, target)

        snapshot = self._capture_state(view)
        try:
            if target not in view.checkpoints:
                view.checkpoints[target] = checkpoint
            for embedded in embedded_votes:
                self._register_checkpoint_vote(view, embedded, target)
            self._finalize_checkpoint_if_quorum(view, target)
            return target
        except Exception:
            self._restore_state(view, snapshot)
            raise

    def _reject(
        self,
        view: _HeightState,
        round_name: str,
        target_hash: bytes,
        reason: str,
    ) -> VoteResult:
        return VoteResult(
            accepted=False,
            counted=False,
            event=None,
            reason=reason,
            state=self._round_state(view, round_name, target_hash),
        )

    def _submit_checkpoint_vote(
        self,
        view: _HeightState,
        vote: Vote,
        checkpoint: Checkpoint | None,
    ) -> VoteResult:
        target = vote.target_hash
        checkpoint_to_store: Checkpoint | None = None
        embedded_votes: tuple[Vote, ...] = ()
        if checkpoint is not None:
            try:
                checkpoint_hash = self._validate_checkpoint(checkpoint)
            except (ValueError, TypeError):
                return self._reject(
                    view, "checkpoint", target, "checkpoint invalide"
                )
            if checkpoint_hash != target:
                return self._reject(
                    view,
                    "checkpoint",
                    target,
                    "cible différente du checkpoint",
                )
            proposal = view.proposals.get(checkpoint.block_hash)
            if (
                proposal is not None
                and proposal.header.state_root != checkpoint.state_root
            ):
                return self._reject(
                    view,
                    "checkpoint",
                    target,
                    "state_root du checkpoint incohérent avec la proposition",
                )
            checkpoint_to_store = checkpoint
            embedded_votes = checkpoint.votes

        if (
            view.checkpoint_finalized_target is not None
            and view.checkpoint_finalized_target != target
        ):
            return self._reject(
                view,
                "checkpoint",
                target,
                "un autre checkpoint est déjà finalisé",
            )
        if checkpoint is None and target not in view.checkpoints:
            return self._reject(
                view,
                "checkpoint",
                target,
                "checkpoint inconnu pour la cible",
            )

        # Les votes embarqués et le vote externe sont prévalidés ensemble.
        incoming_votes = (*embedded_votes, vote)
        conflict = self._checkpoint_conflict(view, target, incoming_votes)
        if conflict is not None:
            self._record_checkpoint_fraud(view, conflict)
            return VoteResult(
                accepted=False,
                counted=False,
                event="FRAUD_DETECTED",
                reason="équivocation: votes signés sur deux cibles",
                state=self._round_state(view, "checkpoint", target),
            )

        snapshot = self._capture_state(view)
        try:
            if (
                checkpoint_to_store is not None
                and target not in view.checkpoints
            ):
                view.checkpoints[target] = checkpoint_to_store
            for embedded in embedded_votes:
                self._register_checkpoint_vote(view, embedded, target)
            counted = self._register_checkpoint_vote(view, vote, target)
            event = self._finalize_checkpoint_if_quorum(view, target)
            return VoteResult(
                accepted=True,
                counted=counted,
                event=event,
                reason=None,
                state=self._round_state(view, "checkpoint", target),
            )
        except Exception:
            self._restore_state(view, snapshot)
            raise

    def submit_vote(
        self,
        vote: Vote,
        *,
        proposal: BlockProposal | None = None,
        checkpoint: Checkpoint | None = None,
    ) -> VoteResult:
        view = self._view
        fallback_target = (
            vote.target_hash
            if isinstance(vote, Vote)
            and type(vote.target_hash) is bytes
            and len(vote.target_hash) == HASH_BYTES
            else b"\x00" * HASH_BYTES
        )
        try:
            vote = _validate_vote_fields(vote, self.committee.height)
        except (TypeError, ValueError) as exc:
            return self._reject(view, "prepare", fallback_target, str(exc))
        round_name = vote.round
        if vote.voter_id not in self.committee.member_ids:
            return self._reject(
                view,
                round_name,
                fallback_target,
                "voter non membre du comité figé",
            )
        expected_key = self._member_keys[vote.voter_id]
        if not hmac.compare_digest(vote.public_key, expected_key):
            return self._reject(
                view,
                round_name,
                fallback_target,
                "clé publique non enregistrée pour ce votant",
            )
        try:
            payload = vote_signing_payload(vote)
            signature_valid = self._backend.verify(
                vote.public_key, payload, vote.signature
            )
        except Exception:
            signature_valid = False
        if signature_valid is not True:
            return self._reject(
                view, round_name, fallback_target, "signature invalide"
            )

        if round_name == "checkpoint":
            return self._submit_checkpoint_vote(view, vote, checkpoint)

        target = vote.target_hash
        proposal_to_store: BlockProposal | None = None
        if proposal is not None:
            if not isinstance(proposal, BlockProposal):
                return self._reject(
                    view, round_name, target, "proposal invalide"
                )
            if not isinstance(proposal.header, BlockHeader):
                return self._reject(
                    view, round_name, target, "proposal invalide"
                )
            if proposal.header.height != vote.height:
                return self._reject(
                    view,
                    round_name,
                    target,
                    "hauteur de proposal incorrecte",
                )
            try:
                proposal_hash = compute_block_hash(proposal)
            except (ValueError, TypeError):
                return self._reject(
                    view, round_name, target, "proposal invalide"
                )
            if proposal_hash != target:
                return self._reject(
                    view,
                    round_name,
                    target,
                    "cible différente de la proposal",
                )
            for existing in view.checkpoints.values():
                if (
                    existing.block_hash == target
                    and existing.state_root != proposal.header.state_root
                ):
                    return self._reject(
                        view,
                        round_name,
                        target,
                        "state_root de la proposition incohérent avec le checkpoint",
                    )
            proposal_to_store = proposal
        elif target not in view.proposals:
            return self._reject(
                view,
                round_name,
                target,
                "proposal inconnue pour la cible",
            )

        # Verrou honnête par (hauteur, round, voter) : un seul target possible.
        lock_key = (round_name, vote.voter_id)
        previous_target = view.locks.get(lock_key)
        if previous_target is not None:
            if previous_target != target:
                self._equivocators_by_height.setdefault(
                    view.height, set()
                ).add(vote.voter_id)
                self._events.append("FRAUD_DETECTED")
                return VoteResult(
                    accepted=False,
                    counted=False,
                    event="FRAUD_DETECTED",
                    reason="équivocation: votes signés sur deux cibles",
                    state=self._round_state(view, round_name, target),
                )
            return VoteResult(
                accepted=True,
                counted=False,
                event=None,
                reason=None,
                state=self._round_state(view, round_name, target),
            )

        if round_name == "prepare":
            if (
                view.prepared_target is not None
                and target != view.prepared_target
            ):
                return self._reject(
                    view,
                    round_name,
                    target,
                    "un autre hash est déjà préparé",
                )
        elif round_name == "commit":
            if view.prepared_target is None or target != view.prepared_target:
                return self._reject(
                    view,
                    round_name,
                    target,
                    "commit refusé: cible non préparée",
                )

        # Toutes les validations ont réussi : mutation atomique de l'état.
        snapshot = self._capture_state(view)
        try:
            view.locks[lock_key] = target
            if proposal_to_store is not None and target not in view.proposals:
                view.proposals[target] = proposal_to_store
            voters = view.votes.setdefault((round_name, target), {})
            voters[vote.voter_id] = vote
            count = len(voters)
            event: str | None = None
            if round_name == "prepare":
                if count >= view.quorum and view.prepared_target is None:
                    view.prepared_target = target
            elif round_name == "commit":
                if (
                    count >= view.quorum
                    and target == view.prepared_target
                    and view.finalized_target is None
                ):
                    # Le stockage est validé avant de déclarer la finalité.
                    self._append_finalized_block(view, target)
                    view.finalized_target = target
                    event = "BLOCK_FINALIZED"
                    self._events.append(event)
            return VoteResult(
                accepted=True,
                counted=True,
                event=event,
                reason=None,
                state=self._round_state(view, round_name, target),
            )
        except Exception:
            self._restore_state(view, snapshot)
            raise

    def _append_finalized_block(
        self,
        view: _HeightState,
        target: bytes,
    ) -> None:
        proposal = view.proposals[target]
        if compute_block_hash(proposal) != target:
            raise ValueError("block_hash de la proposition finalisée incohérent")
        checkpoint = None
        checkpoint_target = view.checkpoint_finalized_target
        if checkpoint_target is not None:
            candidate = view.checkpoints.get(checkpoint_target)
            if candidate is None:
                raise ValueError("checkpoint finalisé inconnu")
            if candidate.height != view.height or candidate.block_hash != target:
                raise ValueError("block_hash du checkpoint finalisé incohérent")
            if candidate.state_root != proposal.header.state_root:
                raise ValueError(
                    "state_root du checkpoint finalisé incohérent avec la proposition"
                )
            if (
                compute_checkpoint_target_hash(
                    view.height, candidate.block_hash, candidate.state_root
                )
                != checkpoint_target
            ):
                raise ValueError("cible du checkpoint finalisé incohérente")
            checkpoint = candidate
        if self._storage is None:
            return
        prepare_votes = tuple(
            sorted(
                view.votes.get(("prepare", target), {}).values(),
                key=lambda item: item.voter_id,
            )
        )
        commit_votes = tuple(
            sorted(
                view.votes.get(("commit", target), {}).values(),
                key=lambda item: item.voter_id,
            )
        )
        block = Block(
            proposal=proposal,
            prepare_votes=prepare_votes,
            commit_votes=commit_votes,
            checkpoint=checkpoint,
        )
        if self._block_state_provider is None:
            self._storage.append_block(block)
            return
        state = self._block_state_provider(block)
        if not isinstance(state, LedgerState):
            raise ValueError("le provider doit retourner un LedgerState")
        append_with_state = getattr(
            self._storage, "append_block_with_state", None
        )
        if not callable(append_with_state):
            raise RuntimeError(
                "stockage actif sans écriture atomique bloc+LedgerState"
            )
        append_with_state(block, state)

    def prune_through_checkpoint(self, height: int) -> PruneResult:
        """Délègue la purge et n'émet l'événement qu'après compactage réussi."""
        if self._storage is None:
            raise RuntimeError("stockage actif requis pour la purge")
        prune = getattr(self._storage, "prune_through_checkpoint", None)
        if not callable(prune):
            raise RuntimeError("stockage actif sans purge par checkpoint")
        result = prune(height)
        if result.purged_through_height >= 0:
            self._events.append("PRUNING_COMPLETED")
        return result

    def advance_height(self) -> Committee:
        view = self._view
        if view.finalized_target is None:
            raise ValueError("aucun bloc finalisé à la hauteur courante")
        next_height = self.committee.height + 1
        excluded = frozenset(
            self._equivocators_by_height.get(view.height, ())
        )
        next_committee = select_committee(
            self._node_ids,
            next_height,
            self.committee.seed,
            self._requested_size,
            excluded=excluded,
        )
        if self._storage is not None:
            register_committee = getattr(
                self._storage, "register_committee", None
            )
            if callable(register_committee):
                register_committee(next_committee)
        self.committee = next_committee
        self._views[next_height] = _HeightState(
            next_height,
            next_committee.quorum,
        )
        return next_committee


__all__ = [
    "ConsensusConflictError",
    "ConsensusEngine",
    "EquivocationError",
    "RoundState",
    "VoteResult",
    "sign_vote",
    "vote_signing_payload",
]
