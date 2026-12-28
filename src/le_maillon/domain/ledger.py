"""Ledger MDS : émission, paiements locaux, carence, FIFO et reconversion."""

from __future__ import annotations

import copy
from typing import Literal

from le_maillon.domain.models import (
    Account,
    LedgerEffect,
    LedgerState,
    LockTranche,
    MonthlyUsage,
    Transaction,
    TreasuryEntry,
)
from le_maillon.domain.money import INT64_MAX, mul_bps
from le_maillon.util.clock import Clock
from le_maillon.util.ids import compute_state_root

MONTH_MS = 30 * 24 * 60 * 60 * 1000
_U32_MAX = 2**32 - 1
_U64_MAX = 2**64 - 1
_ROLES = frozenset({"citizen", "merchant", "association"})
_TX_TYPES = frozenset({"mint", "B2C", "B2B", "reconversion"})


class LedgerError(ValueError):
    """Erreur de validation ou d'application refusée par le ledger."""


def _require_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise LedgerError(f"{name} doit être un entier")
    return value


def _month_index(timestamp_ms: int) -> int:
    return timestamp_ms // MONTH_MS


def _tranche_key(tranche: LockTranche) -> tuple[int, int, str]:
    return (tranche.unlock_at_ms, tranche.minted_at_ms, tranche.tranche_id)


def _entry_key(entry: TreasuryEntry) -> tuple[int, int, str, str]:
    return (
        entry.block_height,
        entry.month_index,
        entry.kind,
        entry.entry_id,
    )


class Ledger:
    """État comptable du ledger avec application atomique des transactions."""

    def __init__(
        self,
        clock: Clock,
        *,
        exit_fee_bps: int = 300,
        quota_bps: int = 10_000,
        treasury_id: str = "treasury",
    ) -> None:
        exit_fee_bps = _require_int(exit_fee_bps, "exit_fee_bps")
        quota_bps = _require_int(quota_bps, "quota_bps")
        if not 0 <= exit_fee_bps <= 10_000:
            raise LedgerError("exit_fee_bps hors plage")
        if not 0 <= quota_bps <= 10_000:
            raise LedgerError("quota_bps hors plage")
        if not isinstance(treasury_id, str) or treasury_id == "":
            raise LedgerError("treasury_id invalide")
        self._clock = clock
        self._exit_fee_bps = exit_fee_bps
        self._quota_bps = quota_bps
        self._treasury_id = treasury_id
        self._state = LedgerState(
            accounts=(Account(treasury_id, "association", ()),),
            treasury_entries=(),
            monthly_usage=(),
            nonces=((treasury_id, 0),),
            minted_total=0,
            burned_total=0,
        )
        self._receipts: dict[str, Transaction] = {}

    def fork(self, *, clock: Clock | None = None) -> Ledger:
        """Copie l'état et les reçus sans copier ni figer l'horloge partagée."""
        fork = Ledger(
            self._clock if clock is None else clock,
            exit_fee_bps=self._exit_fee_bps,
            quota_bps=self._quota_bps,
            treasury_id=self._treasury_id,
        )
        fork._state = copy.deepcopy(self._state)
        fork._receipts = copy.deepcopy(self._receipts)
        return fork

    def register_account(
        self,
        account_id: str,
        role: Literal["citizen", "merchant", "association"],
    ) -> None:
        if not isinstance(account_id, str) or account_id == "":
            raise LedgerError("account_id invalide")
        if not isinstance(role, str) or role not in _ROLES:
            raise LedgerError("rôle invalide")
        if any(
            account.account_id == account_id
            for account in self._state.accounts
        ):
            raise LedgerError(f"compte déjà enregistré: {account_id}")
        accounts = tuple(
            sorted(
                (*self._state.accounts, Account(account_id, role, ())),
                key=lambda account: account.account_id,
            )
        )
        nonces = tuple(sorted({*self._state.nonces, (account_id, 0)}))
        self._state = LedgerState(
            accounts=accounts,
            treasury_entries=self._state.treasury_entries,
            monthly_usage=self._state.monthly_usage,
            nonces=nonces,
            minted_total=self._state.minted_total,
            burned_total=self._state.burned_total,
        )

    def apply(self, tx: Transaction, *, block_height: int) -> LedgerEffect:
        if not isinstance(tx, Transaction):
            raise LedgerError("transaction attendue")
        block_height = _require_int(block_height, "block_height")
        if block_height < 0 or block_height > _U32_MAX:
            raise LedgerError("block_height invalide")
        if not isinstance(tx.tx_id, str) or tx.tx_id == "":
            raise LedgerError("tx_id invalide")
        if tx.tx_id in self._receipts:
            raise LedgerError(f"transaction déjà appliquée: {tx.tx_id}")
        if not isinstance(tx.type, str) or tx.type not in _TX_TYPES:
            raise LedgerError(f"type de transaction invalide: {tx.type!r}")
        if not isinstance(tx.sender, str) or not isinstance(tx.recipient, str):
            raise LedgerError("comptes émetteur/destinataire invalides")
        if not isinstance(tx.memo, str):
            raise LedgerError("memo invalide")

        accounts_by_id = {
            account.account_id: account
            for account in self._state.accounts
        }
        sender_account = accounts_by_id.get(tx.sender)
        recipient_account = accounts_by_id.get(tx.recipient)
        if sender_account is None:
            raise LedgerError(f"compte émetteur inconnu: {tx.sender}")
        if recipient_account is None:
            raise LedgerError(f"compte destinataire inconnu: {tx.recipient}")

        if tx.type == "mint":
            if tx.sender != self._treasury_id:
                raise LedgerError("seule la trésorerie peut émettre un mint")
        elif tx.type == "B2C":
            if (
                sender_account.role != "citizen"
                or recipient_account.role != "merchant"
            ):
                raise LedgerError("B2C exige citizen → merchant")
        elif tx.type == "B2B":
            if (
                sender_account.role != "merchant"
                or recipient_account.role != "merchant"
            ):
                raise LedgerError("B2B exige merchant → merchant")
        else:
            if (
                sender_account.role != "merchant"
                or tx.recipient != self._treasury_id
            ):
                raise LedgerError("reconversion exige merchant → trésorerie")

        if tx.type != "mint" and tx.sender == tx.recipient:
            raise LedgerError("auto-paiement refusé")

        amount = _require_int(tx.amount, "amount")
        if amount <= 0 or amount > INT64_MAX:
            raise LedgerError("montant strictement positif i64 attendu")

        created_at_ms = _require_int(tx.created_at_ms, "created_at_ms")
        if created_at_ms < -(2**63) or created_at_ms > INT64_MAX:
            raise LedgerError("created_at_ms hors plage i64")
        now_ms = self._clock.now_ms()
        if created_at_ms != now_ms:
            raise LedgerError("created_at_ms doit correspondre à l'horloge")

        lock_duration_ms = _require_int(
            tx.lock_duration_ms, "lock_duration_ms"
        )
        if lock_duration_ms < 0 or lock_duration_ms > INT64_MAX:
            raise LedgerError("lock_duration_ms invalide")
        unlock_at_ms = created_at_ms + lock_duration_ms
        if unlock_at_ms > INT64_MAX:
            raise LedgerError("unlock_at_ms hors plage i64")

        nonce = _require_int(tx.nonce, "nonce")
        if not 0 <= nonce <= _U64_MAX:
            raise LedgerError("nonce hors plage u64")
        last_nonce = dict(self._state.nonces).get(tx.sender, 0)
        if nonce <= last_nonce:
            raise LedgerError("nonce déjà utilisé ou inférieur")

        fee_amount = _require_int(tx.fee_amount, "fee_amount")
        net_amount = _require_int(tx.net_amount, "net_amount")
        if not 0 <= fee_amount <= INT64_MAX:
            raise LedgerError("fee_amount invalide")
        if not 0 <= net_amount <= INT64_MAX:
            raise LedgerError("net_amount invalide")

        if tx.type == "reconversion":
            fee = mul_bps(amount, self._exit_fee_bps)
            net = amount - fee
            if fee_amount != fee or net_amount != net:
                raise LedgerError("fee_amount/net_amount incohérents")
        else:
            if fee_amount != 0 or net_amount != 0:
                raise LedgerError(
                    "fee_amount et net_amount doivent être nuls"
                )
            fee, net = 0, 0

        # Toutes les validations d'entrée sont faites : on travaille sur une
        # copie profonde et on n'assignera l'état qu'après succès complet.
        working = copy.deepcopy(self._state)
        tranches_by_id: dict[str, list[LockTranche]] = {
            account.account_id: list(account.tranches)
            for account in working.accounts
        }
        usage_rows: dict[tuple[str, int], list[int]] = {
            (usage.account_id, usage.month_index): [
                usage.eligible_revenue,
                usage.reconverted_gross,
                usage.b2c_volume,
                usage.b2b_volume,
            ]
            for usage in working.monthly_usage
        }

        def add_usage(
            account_id: str,
            month_index: int,
            *,
            eligible: int = 0,
            reconverted: int = 0,
            b2c: int = 0,
            b2b: int = 0,
        ) -> None:
            key = (account_id, month_index)
            row = usage_rows.get(key)
            if row is None:
                row = [0, 0, 0, 0]
                usage_rows[key] = row
            new_eligible = row[0] + eligible
            new_reconverted = row[1] + reconverted
            new_b2c = row[2] + b2c
            new_b2b = row[3] + b2b
            if not -INT64_MAX <= new_eligible <= INT64_MAX:
                raise LedgerError("dépassement de eligible_revenue")
            if not 0 <= new_reconverted <= INT64_MAX:
                raise LedgerError("dépassement de reconverted_gross")
            if not 0 <= new_b2c <= INT64_MAX:
                raise LedgerError("dépassement de b2c_volume")
            if not 0 <= new_b2b <= INT64_MAX:
                raise LedgerError("dépassement de b2b_volume")
            row[0] = new_eligible
            row[1] = new_reconverted
            row[2] = new_b2c
            row[3] = new_b2b

        spent_ids: list[str] = []
        created_entries: list[TreasuryEntry] = []
        minted_total = working.minted_total
        burned_total = working.burned_total

        def select_spend(
            eligible_only: bool,
        ) -> tuple[list[LockTranche], list[LockTranche]]:
            ordered = sorted(tranches_by_id[tx.sender], key=_tranche_key)
            remaining = amount
            kept: list[LockTranche] = []
            parts: list[LockTranche] = []
            for tranche in ordered:
                if remaining > 0 and (
                    not eligible_only or tranche.unlock_at_ms <= now_ms
                ):
                    spent_ids.append(tranche.tranche_id)
                    if tranche.amount <= remaining:
                        remaining -= tranche.amount
                        parts.append(tranche)
                    else:
                        parts.append(
                            LockTranche(
                                tranche_id=tranche.tranche_id,
                                amount=remaining,
                                minted_at_ms=tranche.minted_at_ms,
                                unlock_at_ms=tranche.unlock_at_ms,
                                origin_tx_id=tranche.origin_tx_id,
                            )
                        )
                        kept.append(
                            LockTranche(
                                tranche_id=(
                                    f"{tranche.tranche_id}:rest:{tx.tx_id}"
                                ),
                                amount=tranche.amount - remaining,
                                minted_at_ms=tranche.minted_at_ms,
                                unlock_at_ms=tranche.unlock_at_ms,
                                origin_tx_id=tranche.origin_tx_id,
                            )
                        )
                        remaining = 0
                else:
                    kept.append(tranche)
            if remaining > 0:
                raise LedgerError("solde ou recettes éligibles insuffisants")
            return kept, parts

        if tx.type == "mint":
            new_tranche = LockTranche(
                tranche_id=f"{tx.tx_id}:0",
                amount=amount,
                minted_at_ms=created_at_ms,
                unlock_at_ms=unlock_at_ms,
                origin_tx_id=tx.tx_id,
            )
            tranches_by_id[tx.recipient].append(new_tranche)
            add_usage(
                tx.recipient,
                max(
                    _month_index(created_at_ms),
                    _month_index(unlock_at_ms),
                ),
                eligible=amount,
            )
            minted_total += amount
            if minted_total > INT64_MAX:
                raise LedgerError("dépassement de minted_total")
        elif tx.type in ("B2C", "B2B"):
            kept, spent_parts = select_spend(eligible_only=False)
            tranches_by_id[tx.sender] = kept
            tranches_by_id[tx.recipient].extend(spent_parts)
            for part in spent_parts:
                eligible_month = max(
                    _month_index(created_at_ms),
                    _month_index(part.unlock_at_ms),
                )
                add_usage(tx.sender, eligible_month, eligible=-part.amount)
                add_usage(
                    tx.recipient, eligible_month, eligible=part.amount
                )
            payment_month = _month_index(created_at_ms)
            if tx.type == "B2C":
                add_usage(tx.recipient, payment_month, b2c=amount)
            else:
                add_usage(tx.recipient, payment_month, b2b=amount)
        else:
            kept, _ = select_spend(eligible_only=True)
            current_month = _month_index(now_ms)
            row = usage_rows.get((tx.sender, current_month))
            eligible_revenue = row[0] if row is not None else 0
            reconverted_gross = row[1] if row is not None else 0
            quota = mul_bps(max(0, eligible_revenue), self._quota_bps)
            if reconverted_gross + amount > quota:
                raise LedgerError("quota mensuel de reconversion dépassé")
            tranches_by_id[tx.sender] = kept
            add_usage(tx.sender, current_month, reconverted=amount)
            burned_total += amount
            if burned_total > INT64_MAX:
                raise LedgerError("dépassement de burned_total")
            if fee > 0:
                created_entries.append(
                    TreasuryEntry(
                        entry_id=f"{tx.tx_id}:exit_fee",
                        block_height=block_height,
                        month_index=current_month,
                        kind="exit_fee",
                        amount=fee,
                        related_tx_id=tx.tx_id,
                        created_at_ms=created_at_ms,
                    )
                )

        updated_accounts = tuple(
            sorted(
                (
                    Account(
                        account_id=account.account_id,
                        role=account.role,
                        tranches=tuple(
                            sorted(
                                tranches_by_id[account.account_id],
                                key=_tranche_key,
                            )
                        ),
                    )
                    for account in working.accounts
                ),
                key=lambda account: account.account_id,
            )
        )
        all_entries = tuple(
            sorted(
                (*working.treasury_entries, *created_entries),
                key=_entry_key,
            )
        )
        monthly_usage = tuple(
            MonthlyUsage(
                account_id=account_id,
                month_index=month_index,
                eligible_revenue=row[0],
                reconverted_gross=row[1],
                b2c_volume=row[2],
                b2b_volume=row[3],
            )
            for (account_id, month_index), row in sorted(
                usage_rows.items()
            )
        )
        nonces_map = dict(working.nonces)
        nonces_map[tx.sender] = nonce
        nonces = tuple(sorted(nonces_map.items()))

        new_state = LedgerState(
            accounts=updated_accounts,
            treasury_entries=all_entries,
            monthly_usage=monthly_usage,
            nonces=nonces,
            minted_total=minted_total,
            burned_total=burned_total,
        )
        root = self._state_root_of(new_state)
        self._state = new_state
        self._receipts[tx.tx_id] = tx
        return LedgerEffect(
            state_root=root,
            spent_tranche_ids=tuple(spent_ids),
            treasury_entries=tuple(created_entries),
            fee_amount=fee,
            net_amount=net,
            burned_amount=amount if tx.type == "reconversion" else 0,
        )

    @staticmethod
    def _state_root_of(state: LedgerState) -> bytes:
        return compute_state_root(state)

    def state_root(self) -> bytes:
        return self._state_root_of(self._state)

    def balance(self, account_id: str) -> int:
        for account in self._state.accounts:
            if account.account_id == account_id:
                return account.balance
        raise KeyError(account_id)

    def snapshot(self) -> LedgerState:
        return copy.deepcopy(self._state)

    def receipt(self, tx_id: str) -> Transaction:
        return self._receipts[tx_id]
