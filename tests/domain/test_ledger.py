"""Tests du ledger MDS, des tranches de carence, du FIFO et de l'atomicité."""

from __future__ import annotations

import dataclasses

import pytest

from le_maillon.domain.ledger import Ledger, LedgerError
from le_maillon.domain.models import (
    Account,
    BlockHeader,
    LedgerState,
    LockTranche,
    MonthlyUsage,
    Transaction,
    TreasuryEntry,
)
from le_maillon.domain.serialization import (
    encode_fixed_bytes,
    encode_i64,
    encode_str,
    encode_u32,
    encode_u64,
    encode_u8,
)
from le_maillon.util.clock import SimulatedClock
from le_maillon.util.ids import compute_state_root

PUBLIC_KEY = b"\x11" * 1952
SIGNATURE = b"\x22" * 3309
MONTH_MS = 30 * 24 * 60 * 60 * 1000


def month_of(timestamp_ms: int) -> int:
    return timestamp_ms // MONTH_MS


def make_tx(
    *,
    tx_id: str = "tx-1",
    tx_type: str = "mint",
    sender: str = "treasury",
    recipient: str = "alice",
    amount: int = 1_000_000,
    memo: str = "",
    created_at_ms: int = 0,
    lock_duration_ms: int = 0,
    nonce: int = 1,
    public_key: bytes = PUBLIC_KEY,
    signature: bytes = SIGNATURE,
    fee_amount: int = 0,
    net_amount: int = 0,
) -> Transaction:
    return Transaction(
        tx_id=tx_id,
        type=tx_type,
        sender=sender,
        recipient=recipient,
        amount=amount,
        memo=memo,
        created_at_ms=created_at_ms,
        lock_duration_ms=lock_duration_ms,
        nonce=nonce,
        public_key=public_key,
        signature=signature,
        fee_amount=fee_amount,
        net_amount=net_amount,
    )


@pytest.fixture
def clock() -> SimulatedClock:
    return SimulatedClock()


@pytest.fixture
def ledger(clock: SimulatedClock) -> Ledger:
    instance = Ledger(clock)
    instance.register_account("alice", "citizen")
    instance.register_account("bob", "merchant")
    instance.register_account("carol", "merchant")
    instance.register_account("assoc", "association")
    return instance


def mint_tx(
    clock: SimulatedClock,
    *,
    tx_id: str,
    recipient: str,
    amount: int,
    nonce: int,
    lock_duration_ms: int = 0,
    memo: str = "",
) -> Transaction:
    return make_tx(
        tx_id=tx_id,
        tx_type="mint",
        sender="treasury",
        recipient=recipient,
        amount=amount,
        memo=memo,
        created_at_ms=clock.now_ms(),
        lock_duration_ms=lock_duration_ms,
        nonce=nonce,
    )


def assert_conservation(ledger: Ledger) -> None:
    state = ledger.snapshot()
    assert state.minted_total == (
        sum(account.balance for account in state.accounts) + state.burned_total
    )


def usage_row(
    ledger: Ledger, account_id: str, month_index: int
) -> MonthlyUsage:
    for usage in ledger.snapshot().monthly_usage:
        if usage.account_id == account_id and usage.month_index == month_index:
            return usage
    raise AssertionError(
        f"aucun index mensuel pour {account_id} au mois {month_index}"
    )


def account_of(ledger: Ledger, account_id: str) -> Account:
    for account in ledger.snapshot().accounts:
        if account.account_id == account_id:
            return account
    raise AssertionError(f"compte absent: {account_id}")


def rejected_without_change(
    ledger: Ledger, tx: Transaction, *, block_height: int = 0
) -> None:
    state_before = ledger.snapshot()
    root_before = ledger.state_root()
    with pytest.raises(LedgerError):
        ledger.apply(tx, block_height=block_height)
    assert ledger.snapshot() == state_before
    assert ledger.state_root() == root_before
    with pytest.raises(KeyError):
        ledger.receipt(tx.tx_id)


# --- Modèles et sérialisation canonique -------------------------------------


def test_transaction_canonical_payload_excludes_tx_id_and_signature():
    base = make_tx(tx_id="tx-a", signature=b"\x01" * 3309)
    same_payload = make_tx(tx_id="tx-b", signature=b"\x02" * 3309)
    assert base.canonical_payload() == same_payload.canonical_payload()


def test_transaction_canonical_payload_field_order_and_encoders():
    tx = make_tx(
        tx_id="tx-ignore",
        tx_type="reconversion",
        sender="bob",
        recipient="treasury",
        amount=12_500_000,
        memo="sortie",
        created_at_ms=1_234,
        lock_duration_ms=56,
        nonce=7,
        public_key=b"\xaa" * 1952,
        fee_amount=375_000,
        net_amount=12_125_000,
    )
    expected = b"".join(
        [
            encode_str("reconversion"),
            encode_str("bob"),
            encode_str("treasury"),
            encode_i64(12_500_000),
            encode_str("sortie"),
            encode_i64(1_234),
            encode_i64(56),
            encode_u64(7),
            encode_fixed_bytes(b"\xaa" * 1952, 1952),
            encode_i64(375_000),
            encode_i64(12_125_000),
        ]
    )
    assert tx.canonical_payload() == expected


@pytest.mark.parametrize(
    "changes",
    [
        {"tx_type": "B2C"},
        {"sender": "s"},
        {"recipient": "r"},
        {"amount": 2},
        {"memo": "m"},
        {"created_at_ms": 1},
        {"lock_duration_ms": 1},
        {"nonce": 2},
        {"public_key": b"\x33" * 1952},
        {"fee_amount": 1},
        {"net_amount": 1},
    ],
)
def test_transaction_any_signed_field_changes_payload(changes):
    base = make_tx()
    modified = make_tx(**changes)
    assert modified.canonical_payload() != base.canonical_payload()


def test_block_header_canonical_payload_is_exactly_105_bytes():
    header = BlockHeader(
        version=1,
        height=42,
        timestamp=1_700_000_000,
        previous_hash=b"\x01" * 32,
        state_root=b"\x02" * 32,
        transactions_root=b"\x03" * 32,
    )
    payload = header.canonical_payload()
    assert len(payload) == 105
    expected = b"".join(
        [
            encode_u8(1),
            encode_u32(42),
            encode_u32(1_700_000_000),
            b"\x01" * 32,
            b"\x02" * 32,
            b"\x03" * 32,
        ]
    )
    assert payload == expected


def test_account_balance_is_derived_from_tranches():
    account = Account(
        account_id="bob",
        role="merchant",
        tranches=(
            LockTranche("t1", 100, 1, 10, "tx1"),
            LockTranche("t2", 250, 2, 20, "tx2"),
        ),
    )
    assert account.balance == 350


def test_ledger_state_canonical_payload_starts_with_domain_and_sorts():
    tranche_a = LockTranche("a", 100, 1, 20, "tx-a")
    tranche_b = LockTranche("b", 200, 2, 10, "tx-b")
    account_1 = Account("alice", "citizen", (tranche_a,))
    account_2 = Account("bob", "merchant", (tranche_b,))
    usage_1 = MonthlyUsage("bob", 1, 5, 0, 7, 0)
    usage_0 = MonthlyUsage("alice", 0, 3, 0, 0, 0)
    entry_1 = TreasuryEntry("e1", 2, 0, "exit_fee", 9, "tx1", 50)
    entry_0 = TreasuryEntry("e0", 1, 0, "exit_fee", 4, "tx0", 40)
    unsorted = LedgerState(
        accounts=(account_2, account_1),
        treasury_entries=(entry_1, entry_0),
        monthly_usage=(usage_1, usage_0),
        nonces=(("bob", 2), ("alice", 1)),
        minted_total=300,
        burned_total=0,
    )
    sorted_state = LedgerState(
        accounts=(account_1, account_2),
        treasury_entries=(entry_0, entry_1),
        monthly_usage=(usage_0, usage_1),
        nonces=(("alice", 1), ("bob", 2)),
        minted_total=300,
        burned_total=0,
    )
    payload = unsorted.canonical_payload()
    assert payload.startswith(encode_str("le-maillon:state:v1"))
    assert payload == sorted_state.canonical_payload()


# --- Initialisation ----------------------------------------------------------


def test_constructor_registers_treasury_as_association(clock):
    ledger = Ledger(clock)
    treasury = account_of(ledger, "treasury")
    assert treasury.role == "association"
    assert ledger.balance("treasury") == 0
    assert ledger.snapshot().nonces == (("treasury", 0),)
    assert ledger.state_root() == ledger.state_root()
    assert len(ledger.state_root()) == 32


def test_register_account_rejects_duplicate_and_unknown_role(ledger):
    with pytest.raises(LedgerError):
        ledger.register_account("alice", "citizen")
    with pytest.raises(LedgerError):
        ledger.register_account("dave", "invalid")  # type: ignore[arg-type]
    with pytest.raises(LedgerError):
        ledger.register_account("treasury", "association")


# --- Mint, paiements locaux et conservation ---------------------------------


def test_mint_creates_tranche_and_derived_balance(ledger, clock):
    tx = mint_tx(
        clock, tx_id="mint-1", recipient="alice", amount=12_500_000, nonce=1,
        lock_duration_ms=5_000,
    )
    root_before = ledger.state_root()
    effect = ledger.apply(tx, block_height=3)

    assert effect.spent_tranche_ids == ()
    assert effect.treasury_entries == ()
    assert effect.fee_amount == 0
    assert effect.net_amount == 0
    assert effect.burned_amount == 0
    assert effect.state_root == ledger.state_root()
    assert ledger.state_root() != root_before
    assert len(effect.state_root) == 32

    assert ledger.balance("alice") == 12_500_000
    assert account_of(ledger, "alice").tranches == (
        LockTranche(
            tranche_id="mint-1:0",
            amount=12_500_000,
            minted_at_ms=0,
            unlock_at_ms=5_000,
            origin_tx_id="mint-1",
        ),
    )
    state = ledger.snapshot()
    assert state.minted_total == 12_500_000
    assert state.burned_total == 0
    assert dict(state.nonces)["treasury"] == 1
    assert ledger.receipt("mint-1") == tx
    eligible_month = month_of(5_000)
    assert usage_row(ledger, "alice", eligible_month).eligible_revenue == 12_500_000
    assert_conservation(ledger)


def test_b2c_before_unlock_is_accepted_and_keeps_tranche_metadata(ledger, clock):
    mint = mint_tx(
        clock, tx_id="mint-1", recipient="alice", amount=10_000_000, nonce=1,
        lock_duration_ms=10_000,
    )
    ledger.apply(mint, block_height=0)

    clock.advance_ms(1_000)
    payment = make_tx(
        tx_id="b2c-1",
        tx_type="B2C",
        sender="alice",
        recipient="bob",
        amount=4_000_000,
        created_at_ms=clock.now_ms(),
        nonce=1,
    )
    effect = ledger.apply(payment, block_height=1)

    assert effect.spent_tranche_ids == ("mint-1:0",)
    assert effect.fee_amount == 0
    assert effect.net_amount == 0
    assert effect.burned_amount == 0
    assert effect.treasury_entries == ()
    assert ledger.balance("alice") == 6_000_000
    assert ledger.balance("bob") == 4_000_000
    assert account_of(ledger, "bob").tranches == (
        LockTranche(
            tranche_id="mint-1:0",
            amount=4_000_000,
            minted_at_ms=0,
            unlock_at_ms=10_000,
            origin_tx_id="mint-1",
        ),
    )
    # Le reliquat reçoit son propre identifiant avec les mêmes métadonnées.
    remainder = account_of(ledger, "alice").tranches[0]
    assert remainder == LockTranche(
        tranche_id="mint-1:0:rest:b2c-1",
        amount=6_000_000,
        minted_at_ms=0,
        unlock_at_ms=10_000,
        origin_tx_id="mint-1",
    )
    payment_month = month_of(clock.now_ms())
    assert usage_row(ledger, "bob", payment_month).b2c_volume == 4_000_000
    assert usage_row(ledger, "bob", month_of(10_000)).eligible_revenue == 4_000_000
    assert_conservation(ledger)


def test_b2b_self_payment_is_refused_atomically(ledger, clock):
    ledger.apply(
        mint_tx(clock, tx_id="mint-bob-self", recipient="bob", amount=100, nonce=1),
        block_height=0,
    )
    tx = make_tx(
        tx_id="b2b-self",
        tx_type="B2B",
        sender="bob",
        recipient="bob",
        amount=40,
        created_at_ms=clock.now_ms(),
        nonce=1,
    )
    rejected_without_change(ledger, tx, block_height=1)


def test_b2b_before_unlock_indexes_volume_for_recipient(ledger, clock):
    ledger.apply(
        mint_tx(clock, tx_id="mint-bob", recipient="bob", amount=9_000_000, nonce=1,
                lock_duration_ms=50_000),
        block_height=0,
    )
    payment = make_tx(
        tx_id="b2b-1",
        tx_type="B2B",
        sender="bob",
        recipient="carol",
        amount=3_000_000,
        created_at_ms=clock.now_ms(),
        nonce=1,
    )
    effect = ledger.apply(payment, block_height=1)

    assert effect.spent_tranche_ids == ("mint-bob:0",)
    assert ledger.balance("bob") == 6_000_000
    assert ledger.balance("carol") == 3_000_000
    assert account_of(ledger, "carol").tranches[0].unlock_at_ms == 50_000
    month = month_of(clock.now_ms())
    assert usage_row(ledger, "carol", month).b2b_volume == 3_000_000
    assert usage_row(ledger, "carol", month).b2c_volume == 0
    assert usage_row(ledger, "carol", month_of(50_000)).eligible_revenue == 3_000_000
    assert_conservation(ledger)


# --- Reconversion, carence, frais, quota ------------------------------------


def test_reconversion_refused_before_unlock_then_accepted_after_advance(ledger, clock):
    ledger.apply(
        mint_tx(clock, tx_id="mint-bob", recipient="bob", amount=12_500_000, nonce=1,
                lock_duration_ms=10_000),
        block_height=0,
    )
    # Rend les recettes éligibles du mois courant pour isoler la carence.
    clock.advance_ms(0)
    reconversion = make_tx(
        tx_id="reconv-1",
        tx_type="reconversion",
        sender="bob",
        recipient="treasury",
        amount=12_500_000,
        created_at_ms=clock.now_ms(),
        nonce=1,
        fee_amount=375_000,
        net_amount=12_125_000,
    )
    rejected_without_change(ledger, reconversion, block_height=1)
    assert ledger.balance("bob") == 12_500_000

    clock.advance_ms(5_000)
    reconversion_too_early = make_tx(
        tx_id="reconv-0",
        tx_type="reconversion",
        sender="bob",
        recipient="treasury",
        amount=12_500_000,
        created_at_ms=clock.now_ms(),
        nonce=1,
        fee_amount=375_000,
        net_amount=12_125_000,
    )
    rejected_without_change(ledger, reconversion_too_early, block_height=1)

    clock.advance_ms(5_000)
    accepted = make_tx(
        tx_id="reconv-2",
        tx_type="reconversion",
        sender="bob",
        recipient="treasury",
        amount=12_500_000,
        created_at_ms=clock.now_ms(),
        nonce=1,
        fee_amount=375_000,
        net_amount=12_125_000,
    )
    root_before = ledger.state_root()
    effect = ledger.apply(accepted, block_height=2)

    assert effect.spent_tranche_ids == ("mint-bob:0",)
    assert effect.fee_amount == 375_000
    assert effect.net_amount == 12_125_000
    assert effect.burned_amount == 12_500_000
    assert effect.state_root == ledger.state_root()
    assert ledger.state_root() != root_before
    assert ledger.balance("bob") == 0
    assert ledger.receipt("reconv-2") == accepted

    month = month_of(clock.now_ms())
    assert usage_row(ledger, "bob", month).reconverted_gross == 12_500_000
    state = ledger.snapshot()
    assert state.burned_total == 12_500_000
    assert state.minted_total == 12_500_000
    assert len(effect.treasury_entries) == 1
    entry = effect.treasury_entries[0]
    assert entry.kind == "exit_fee"
    assert entry.amount == 375_000
    assert entry.related_tx_id == "reconv-2"
    assert entry.block_height == 2
    assert entry.month_index == month
    assert entry.created_at_ms == clock.now_ms()
    assert state.treasury_entries == (entry,)
    assert_conservation(ledger)


def test_reconversion_with_total_balance_but_locked_tranches_is_refused(ledger, clock):
    ledger.apply(
        mint_tx(clock, tx_id="mint-bob", recipient="bob", amount=5_000_000, nonce=1,
                lock_duration_ms=100_000),
        block_height=0,
    )
    tx_too_much = make_tx(
        tx_id="reconv-locked",
        tx_type="reconversion",
        sender="bob",
        recipient="treasury",
        amount=5_000_000,
        created_at_ms=clock.now_ms(),
        nonce=1,
        fee_amount=150_000,
        net_amount=4_850_000,
    )
    rejected_without_change(ledger, tx_too_much, block_height=1)


def test_reconversion_12_5_mds_at_3_percent_exact_fee_and_net(ledger, clock):
    # 12,5 MDS = 12_500_000 unités de base.
    ledger.apply(
        mint_tx(clock, tx_id="mint-bob", recipient="bob", amount=12_500_000, nonce=1),
        block_height=0,
    )
    tx = make_tx(
        tx_id="reconv-exact",
        tx_type="reconversion",
        sender="bob",
        recipient="treasury",
        amount=12_500_000,
        created_at_ms=clock.now_ms(),
        nonce=1,
        fee_amount=375_000,
        net_amount=12_125_000,
    )
    effect = ledger.apply(tx, block_height=1)
    assert effect.fee_amount == 375_000
    assert effect.net_amount == 12_125_000
    assert effect.burned_amount == 12_500_000
    assert_conservation(ledger)


def test_reconversion_quota_exceeded_is_refused_atomically(clock):
    ledger = Ledger(clock, quota_bps=5_000)
    ledger.register_account("bob", "merchant")
    ledger.apply(
        mint_tx(clock, tx_id="mint-bob", recipient="bob", amount=10_000_000, nonce=1),
        block_height=0,
    )
    # Quota 50 % de 10 MDS = 5 MDS.
    too_large = make_tx(
        tx_id="reconv-too-large",
        tx_type="reconversion",
        sender="bob",
        recipient="treasury",
        amount=5_000_001,
        created_at_ms=clock.now_ms(),
        nonce=1,
        fee_amount=150_000,
        net_amount=4_850_001,
    )
    rejected_without_change(ledger, too_large, block_height=1)

    accepted = make_tx(
        tx_id="reconv-at-quota",
        tx_type="reconversion",
        sender="bob",
        recipient="treasury",
        amount=5_000_000,
        created_at_ms=clock.now_ms(),
        nonce=1,
        fee_amount=150_000,
        net_amount=4_850_000,
    )
    ledger.apply(accepted, block_height=1)
    assert ledger.balance("bob") == 5_000_000

    over_remaining = make_tx(
        tx_id="reconv-over-remaining",
        tx_type="reconversion",
        sender="bob",
        recipient="treasury",
        amount=1,
        created_at_ms=clock.now_ms(),
        nonce=2,
        fee_amount=0,
        net_amount=1,
    )
    rejected_without_change(ledger, over_remaining, block_height=2)
    assert_conservation(ledger)


def test_reconversion_without_eligible_revenue_is_refused(ledger, clock):
    # Les recettes d'une tranche débloquée le mois suivant ne sont pas
    # éligibles au mois courant.
    ledger.apply(
        mint_tx(clock, tx_id="mint-bob", recipient="bob", amount=4_000_000, nonce=1,
                lock_duration_ms=MONTH_MS),
        block_height=0,
    )
    tx = make_tx(
        tx_id="reconv-no-revenue",
        tx_type="reconversion",
        sender="bob",
        recipient="treasury",
        amount=4_000_000,
        created_at_ms=clock.now_ms(),
        nonce=1,
        fee_amount=120_000,
        net_amount=3_880_000,
    )
    rejected_without_change(ledger, tx, block_height=1)


# --- FIFO et découpe ---------------------------------------------------------


def test_fifo_orders_by_unlock_at_ms_then_minted_at_then_tranche_id(ledger, clock):
    # Même unlock_at_ms (5_000), minted_at croissant et identifiants inversés.
    ledger.apply(
        mint_tx(clock, tx_id="m-z", recipient="alice", amount=10, nonce=1,
                lock_duration_ms=5_000),
        block_height=0,
    )
    clock.advance_ms(1_000)
    ledger.apply(
        mint_tx(clock, tx_id="m-a", recipient="alice", amount=10, nonce=2,
                lock_duration_ms=4_000),
        block_height=0,
    )
    # Unlock plus précoce malgré un minted_at plus tardif.
    clock.advance_ms(1_000)
    ledger.apply(
        mint_tx(clock, tx_id="m-early", recipient="alice", amount=20, nonce=3,
                lock_duration_ms=1_000),
        block_height=0,
    )

    tx = make_tx(
        tx_id="pay-1",
        tx_type="B2C",
        sender="alice",
        recipient="bob",
        amount=25,
        created_at_ms=clock.now_ms(),
        nonce=1,
    )
    effect = ledger.apply(tx, block_height=1)

    # m-early (unlock 3_000) est dépensée en premier, puis m-z (unlock
    # 5_000, minted 0) avant m-a (unlock 5_000, minted 1_000).
    assert effect.spent_tranche_ids == ("m-early:0", "m-z:0")
    alice_tranches = {t.tranche_id: t for t in account_of(ledger, "alice").tranches}
    assert alice_tranches["m-a:0"].amount == 10
    assert alice_tranches["m-z:0:rest:pay-1"].amount == 5
    bob_tranches = account_of(ledger, "bob").tranches
    assert [(t.tranche_id, t.amount) for t in bob_tranches] == [
        ("m-early:0", 20),
        ("m-z:0", 5),
    ]

    clock.advance_ms(1)
    # Le reliquat de m-z garde minted_at=0 et précède donc m-a (minted 1_000).
    tx2 = make_tx(
        tx_id="pay-2",
        tx_type="B2C",
        sender="alice",
        recipient="bob",
        amount=10,
        created_at_ms=clock.now_ms(),
        nonce=2,
    )
    effect2 = ledger.apply(tx2, block_height=2)
    # Le reliquat de m-z (minted 0) est consommé avant m-a (minted 1_000),
    # puis m-a est découpée partiellement.
    assert effect2.spent_tranche_ids == ("m-z:0:rest:pay-1", "m-a:0")
    alice_ids = {t.tranche_id: t.amount for t in account_of(ledger, "alice").tranches}
    assert alice_ids == {"m-a:0:rest:pay-2": 5}
    assert_conservation(ledger)


def test_fifo_tie_break_on_tranche_id_with_same_minted_at(ledger, clock):
    ledger.apply(
        mint_tx(clock, tx_id="m-z", recipient="alice", amount=10, nonce=1,
                lock_duration_ms=100),
        block_height=0,
    )
    ledger.apply(
        mint_tx(clock, tx_id="m-a", recipient="alice", amount=10, nonce=2,
                lock_duration_ms=100),
        block_height=0,
    )
    tx = make_tx(
        tx_id="pay-tie",
        tx_type="B2C",
        sender="alice",
        recipient="bob",
        amount=10,
        created_at_ms=clock.now_ms(),
        nonce=1,
    )
    effect = ledger.apply(tx, block_height=1)
    assert effect.spent_tranche_ids == ("m-a:0",)
    assert account_of(ledger, "alice").tranches == (
        LockTranche("m-z:0", 10, 0, 100, "m-z"),
    )


def test_fifo_partial_spend_keeps_metadata_and_creates_remainder(ledger, clock):
    ledger.apply(
        mint_tx(clock, tx_id="mint-1", recipient="alice", amount=100, nonce=1,
                lock_duration_ms=4_000),
        block_height=0,
    )
    clock.advance_ms(500)
    tx = make_tx(
        tx_id="pay-partial",
        tx_type="B2C",
        sender="alice",
        recipient="bob",
        amount=40,
        created_at_ms=clock.now_ms(),
        nonce=1,
    )
    effect = ledger.apply(tx, block_height=1)
    assert effect.spent_tranche_ids == ("mint-1:0",)
    spent = account_of(ledger, "bob").tranches
    assert spent == (
        LockTranche("mint-1:0", 40, 0, 4_000, "mint-1"),
    )
    rest = account_of(ledger, "alice").tranches
    assert rest == (
        LockTranche(
            "mint-1:0:rest:pay-partial", 60, 0, 4_000, "mint-1"
        ),
    )
    assert_conservation(ledger)


# --- Validations et atomicité ------------------------------------------------


def test_nonce_reuse_or_lower_or_zero_is_refused_atomically(ledger, clock):
    first = mint_tx(clock, tx_id="mint-1", recipient="alice", amount=100, nonce=1)
    ledger.apply(first, block_height=0)
    state_before = ledger.snapshot()
    root_before = ledger.state_root()

    reused = mint_tx(clock, tx_id="mint-reuse", recipient="alice", amount=100, nonce=1)
    rejected_without_change(ledger, reused, block_height=1)

    lower = mint_tx(clock, tx_id="mint-lower", recipient="alice", amount=100, nonce=0)
    rejected_without_change(ledger, lower, block_height=1)

    zero_first_nonce = make_tx(
        tx_id="b2c-zero",
        tx_type="B2C",
        sender="alice",
        recipient="bob",
        amount=10,
        created_at_ms=clock.now_ms(),
        nonce=0,
    )
    rejected_without_change(ledger, zero_first_nonce, block_height=1)

    assert ledger.snapshot() == state_before
    assert ledger.state_root() == root_before
    assert ledger.receipt("mint-1") == first


def test_insufficient_balance_is_refused_atomically(ledger, clock):
    ledger.apply(
        mint_tx(clock, tx_id="mint-1", recipient="alice", amount=100, nonce=1),
        block_height=0,
    )
    tx = make_tx(
        tx_id="b2c-too-much",
        tx_type="B2C",
        sender="alice",
        recipient="bob",
        amount=101,
        created_at_ms=clock.now_ms(),
        nonce=1,
    )
    rejected_without_change(ledger, tx, block_height=1)
    assert ledger.balance("alice") == 100
    assert ledger.balance("bob") == 0


@pytest.mark.parametrize(
    ("tx_type", "sender", "recipient"),
    [
        ("mint", "alice", "bob"),
        ("mint", "assoc", "bob"),
        ("mint", "treasury", "unknown"),
        ("B2C", "alice", "assoc"),
        ("B2C", "alice", "alice"),
        ("B2C", "bob", "carol"),
        ("B2C", "alice", "treasury"),
        ("B2B", "alice", "bob"),
        ("B2B", "bob", "alice"),
        ("B2B", "assoc", "treasury"),
        ("reconversion", "alice", "treasury"),
        ("reconversion", "bob", "assoc"),
        ("reconversion", "assoc", "treasury"),
        ("unknown", "treasury", "bob"),
    ],
)
def test_bad_type_or_role_pairs_are_refused_atomically(
    ledger, clock, tx_type, sender, recipient
):
    # Donne un solde à tous les comptes pour ne pas masquer l'erreur de rôle.
    ledger.apply(
        mint_tx(clock, tx_id="mint-a", recipient="alice", amount=1_000, nonce=1),
        block_height=0,
    )
    ledger.apply(
        mint_tx(clock, tx_id="mint-b", recipient="bob", amount=1_000, nonce=2),
        block_height=0,
    )
    ledger.apply(
        mint_tx(clock, tx_id="mint-t", recipient="treasury", amount=1_000, nonce=3),
        block_height=0,
    )
    if tx_type == "reconversion":
        fee_amount, net_amount = 3, 97
    else:
        fee_amount, net_amount = 0, 0
    tx = make_tx(
        tx_id=f"bad-{tx_type}-{sender}-{recipient}",
        tx_type=tx_type,
        sender=sender,
        recipient=recipient,
        amount=100,
        created_at_ms=clock.now_ms(),
        nonce=1,
        fee_amount=fee_amount,
        net_amount=net_amount,
    )
    rejected_without_change(ledger, tx, block_height=1)


@pytest.mark.parametrize("bad_amount", [0, -1, True, 2**63])
def test_invalid_amount_is_refused_atomically(ledger, clock, bad_amount):
    tx = mint_tx(clock, tx_id="mint-bad", recipient="alice", amount=1, nonce=1)
    tx = dataclasses.replace(tx, amount=bad_amount)
    rejected_without_change(ledger, tx, block_height=0)


@pytest.mark.parametrize(
    ("fee_amount", "net_amount"),
    [
        (0, 12_500_000),
        (375_001, 12_125_000),
        (375_000, 12_125_001),
        (375_000, 0),
    ],
)
def test_reconversion_with_incorrect_fee_or_net_is_refused_atomically(
    ledger, clock, fee_amount, net_amount
):
    ledger.apply(
        mint_tx(clock, tx_id="mint-bob", recipient="bob", amount=12_500_000, nonce=1),
        block_height=0,
    )
    tx = make_tx(
        tx_id="reconv-bad-fee",
        tx_type="reconversion",
        sender="bob",
        recipient="treasury",
        amount=12_500_000,
        created_at_ms=clock.now_ms(),
        nonce=1,
        fee_amount=fee_amount,
        net_amount=net_amount,
    )
    rejected_without_change(ledger, tx, block_height=1)


@pytest.mark.parametrize("tx_type", ["mint", "B2C", "B2B"])
def test_non_reconversion_requires_zero_fee_and_net(ledger, clock, tx_type):
    ledger.apply(
        mint_tx(clock, tx_id="mint-t", recipient="treasury", amount=1_000, nonce=1),
        block_height=0,
    )
    ledger.apply(
        mint_tx(clock, tx_id="mint-b", recipient="bob", amount=1_000, nonce=2),
        block_height=0,
    )
    ledger.apply(
        mint_tx(clock, tx_id="mint-a", recipient="alice", amount=1_000, nonce=3),
        block_height=0,
    )
    sender, recipient = {
        "mint": ("treasury", "alice"),
        "B2C": ("alice", "bob"),
        "B2B": ("bob", "carol"),
    }[tx_type]
    if tx_type == "B2B":
        ledger.apply(
            mint_tx(clock, tx_id="mint-c", recipient="carol", amount=1, nonce=4),
            block_height=0,
        )
    base = make_tx(
        tx_id="fee-nonzero",
        tx_type=tx_type,
        sender=sender,
        recipient=recipient,
        amount=10,
        created_at_ms=clock.now_ms(),
        nonce=4 if sender == "treasury" else 1,
    )
    rejected_without_change(
        ledger, dataclasses.replace(base, fee_amount=1), block_height=1
    )
    rejected_without_change(
        ledger, dataclasses.replace(base, net_amount=1), block_height=1
    )


def test_timestamp_must_match_clock_and_block_height_must_be_non_negative(
    ledger, clock
):
    ledger.apply(
        mint_tx(clock, tx_id="mint-bob", recipient="bob", amount=1_000, nonce=1),
        block_height=0,
    )
    wrong_time = make_tx(
        tx_id="wrong-time",
        tx_type="B2C",
        sender="bob",
        recipient="carol",
        amount=10,
        created_at_ms=clock.now_ms() + 1,
        nonce=1,
    )
    rejected_without_change(ledger, wrong_time, block_height=1)

    negative_height = make_tx(
        tx_id="negative-height",
        tx_type="B2C",
        sender="bob",
        recipient="carol",
        amount=10,
        created_at_ms=clock.now_ms(),
        nonce=1,
    )
    rejected_without_change(ledger, negative_height, block_height=-1)


@pytest.mark.parametrize("bad_nonce", [-1, 2**64, True, "1"])
def test_invalid_nonce_is_refused_atomically(ledger, clock, bad_nonce):
    tx = make_tx(
        tx_id="bad-nonce",
        tx_type="mint",
        sender="treasury",
        recipient="alice",
        amount=100,
        created_at_ms=clock.now_ms(),
        nonce=bad_nonce,
    )
    rejected_without_change(ledger, tx, block_height=0)


def test_failed_reconversion_leaves_everything_unchanged(clock):
    quota_ledger = Ledger(clock, quota_bps=1_000)
    quota_ledger.register_account("bob", "merchant")
    quota_ledger.apply(
        mint_tx(clock, tx_id="mint-q", recipient="bob", amount=1_000, nonce=1),
        block_height=0,
    )
    quota_ledger.apply(
        make_tx(
            tx_id="reconv-ok",
            tx_type="reconversion",
            sender="bob",
            recipient="treasury",
            amount=100,
            created_at_ms=clock.now_ms(),
            nonce=1,
            fee_amount=3,
            net_amount=97,
        ),
        block_height=1,
    )
    state_before = quota_ledger.snapshot()
    root_before = quota_ledger.state_root()
    over_quota = make_tx(
        tx_id="reconv-over",
        tx_type="reconversion",
        sender="bob",
        recipient="treasury",
        amount=101,
        created_at_ms=clock.now_ms(),
        nonce=2,
        fee_amount=3,
        net_amount=98,
    )
    rejected_without_change(quota_ledger, over_quota, block_height=2)
    assert quota_ledger.snapshot() == state_before
    assert quota_ledger.state_root() == root_before


# --- Snapshot, reçus et état ------------------------------------------------


def test_snapshot_is_deep_and_cannot_mutate_ledger_state(ledger, clock):
    ledger.apply(
        mint_tx(clock, tx_id="mint-1", recipient="alice", amount=100, nonce=1),
        block_height=0,
    )
    first = ledger.snapshot()
    second = ledger.snapshot()
    assert first == second
    assert first is not second
    assert first.accounts[0] is not second.accounts[0]
    assert first.accounts[0].tranches[0] is not second.accounts[0].tranches[0]

    tampered_account = dataclasses.replace(
        first.accounts[0],
        tranches=(),
    )
    object.__setattr__(first, "accounts", (tampered_account, *first.accounts[1:]))
    assert ledger.snapshot() == second
    assert ledger.balance("alice") == 100


def test_receipt_present_only_after_success(ledger, clock):
    tx = mint_tx(clock, tx_id="mint-1", recipient="alice", amount=100, nonce=1)
    with pytest.raises(KeyError):
        ledger.receipt("mint-1")
    ledger.apply(tx, block_height=0)
    assert ledger.receipt("mint-1") == tx

    rejected = mint_tx(clock, tx_id="mint-2", recipient="alice", amount=100, nonce=1)
    with pytest.raises(LedgerError):
        ledger.apply(rejected, block_height=1)
    with pytest.raises(KeyError):
        ledger.receipt("mint-2")


def test_state_root_is_deterministic_and_changes_after_register(clock):
    first = Ledger(SimulatedClock())
    second = Ledger(SimulatedClock())
    assert first.state_root() == second.state_root()
    root_before = first.state_root()
    first.register_account("alice", "citizen")
    assert first.state_root() != root_before
    second.register_account("alice", "citizen")
    assert first.state_root() == second.state_root()


def test_ledger_state_root_equals_real_merkle_state_root(clock):
    ledger = Ledger(clock)
    assert ledger.state_root() == compute_state_root(ledger.snapshot())

    root_before = ledger.state_root()
    ledger.register_account("alice", "citizen")
    assert ledger.state_root() == compute_state_root(ledger.snapshot())
    assert ledger.state_root() != root_before

    root_before = ledger.state_root()
    ledger.apply(
        mint_tx(clock, tx_id="mint-merkle", recipient="alice", amount=100, nonce=1),
        block_height=0,
    )
    assert ledger.state_root() == compute_state_root(ledger.snapshot())
    assert ledger.state_root() != root_before


def test_b2b_two_merchant_cycle_creates_no_net_eligible_revenue(clock):
    ledger = Ledger(clock, quota_bps=5_000)
    ledger.register_account("bob", "merchant")
    ledger.register_account("carol", "merchant")
    ledger.apply(
        mint_tx(
            clock,
            tx_id="mint-cycle",
            recipient="bob",
            amount=100,
            nonce=1,
            lock_duration_ms=1_000,
        ),
        block_height=0,
    )
    clock.advance_ms(1_000)
    ledger.apply(
        make_tx(
            tx_id="b2b-bob-carol",
            tx_type="B2B",
            sender="bob",
            recipient="carol",
            amount=100,
            created_at_ms=clock.now_ms(),
            nonce=1,
        ),
        block_height=1,
    )
    ledger.apply(
        make_tx(
            tx_id="b2b-carol-bob",
            tx_type="B2B",
            sender="carol",
            recipient="bob",
            amount=100,
            created_at_ms=clock.now_ms(),
            nonce=1,
        ),
        block_height=2,
    )

    month = month_of(clock.now_ms())
    assert usage_row(ledger, "bob", month).eligible_revenue == 100
    assert usage_row(ledger, "carol", month).eligible_revenue == 0
    assert ledger.balance("bob") == 100
    assert ledger.balance("carol") == 0

    # Quota 50 % de 100 = 50 : 100 doit être refusé atomiquement.
    rejected_without_change(
        ledger,
        make_tx(
            tx_id="reconv-cycle-100",
            tx_type="reconversion",
            sender="bob",
            recipient="treasury",
            amount=100,
            created_at_ms=clock.now_ms(),
            nonce=2,
            fee_amount=3,
            net_amount=97,
        ),
        block_height=3,
    )
    effect = ledger.apply(
        make_tx(
            tx_id="reconv-cycle-50",
            tx_type="reconversion",
            sender="bob",
            recipient="treasury",
            amount=50,
            created_at_ms=clock.now_ms(),
            nonce=2,
            fee_amount=1,
            net_amount=49,
        ),
        block_height=3,
    )
    assert effect.fee_amount == 1
    assert effect.net_amount == 49
    assert effect.burned_amount == 50
    assert ledger.balance("bob") == 50
    assert_conservation(ledger)


def test_b2b_genuine_transfer_moves_eligible_revenue_to_recipient(ledger, clock):
    ledger.apply(
        mint_tx(
            clock,
            tx_id="mint-genuine",
            recipient="bob",
            amount=100,
            nonce=1,
        ),
        block_height=0,
    )
    ledger.apply(
        make_tx(
            tx_id="b2b-genuine",
            tx_type="B2B",
            sender="bob",
            recipient="carol",
            amount=100,
            created_at_ms=clock.now_ms(),
            nonce=1,
        ),
        block_height=1,
    )
    month = month_of(clock.now_ms())
    assert usage_row(ledger, "bob", month).eligible_revenue == 0
    assert usage_row(ledger, "carol", month).eligible_revenue == 100
    assert ledger.balance("bob") == 0
    assert ledger.balance("carol") == 100

    effect = ledger.apply(
        make_tx(
            tx_id="reconv-carol",
            tx_type="reconversion",
            sender="carol",
            recipient="treasury",
            amount=100,
            created_at_ms=clock.now_ms(),
            nonce=1,
            fee_amount=3,
            net_amount=97,
        ),
        block_height=2,
    )
    assert effect.fee_amount == 3
    assert effect.net_amount == 97
    assert effect.burned_amount == 100
    assert_conservation(ledger)


def test_revenue_received_after_unlock_is_eligible_in_receipt_month(ledger, clock):
    ledger.apply(
        mint_tx(
            clock,
            tx_id="mint-late-receipt",
            recipient="alice",
            amount=100,
            nonce=1,
            lock_duration_ms=MONTH_MS,
        ),
        block_height=0,
    )
    clock.advance_ms(2 * MONTH_MS + 1_000)
    current_month = month_of(clock.now_ms())
    assert current_month == 2
    ledger.apply(
        make_tx(
            tx_id="b2c-after-unlock",
            tx_type="B2C",
            sender="alice",
            recipient="bob",
            amount=100,
            created_at_ms=clock.now_ms(),
            nonce=1,
        ),
        block_height=1,
    )
    assert usage_row(ledger, "bob", 2).eligible_revenue == 100

    effect = ledger.apply(
        make_tx(
            tx_id="reconv-after-unlock",
            tx_type="reconversion",
            sender="bob",
            recipient="treasury",
            amount=100,
            created_at_ms=clock.now_ms(),
            nonce=1,
            fee_amount=3,
            net_amount=97,
        ),
        block_height=2,
    )
    assert effect.fee_amount == 3
    assert effect.net_amount == 97
    assert_conservation(ledger)


def test_revenue_received_before_unlock_becomes_eligible_at_unlock_month(
    ledger, clock
):
    ledger.apply(
        mint_tx(
            clock,
            tx_id="mint-early-payment",
            recipient="alice",
            amount=100,
            nonce=1,
            lock_duration_ms=MONTH_MS,
        ),
        block_height=0,
    )
    clock.advance_ms(1_000)
    ledger.apply(
        make_tx(
            tx_id="b2c-before-unlock",
            tx_type="B2C",
            sender="alice",
            recipient="bob",
            amount=100,
            created_at_ms=clock.now_ms(),
            nonce=1,
        ),
        block_height=1,
    )
    assert usage_row(ledger, "bob", 0).eligible_revenue == 0
    assert usage_row(ledger, "bob", 1).eligible_revenue == 100

    rejected_without_change(
        ledger,
        make_tx(
            tx_id="reconv-too-early",
            tx_type="reconversion",
            sender="bob",
            recipient="treasury",
            amount=100,
            created_at_ms=clock.now_ms(),
            nonce=1,
            fee_amount=3,
            net_amount=97,
        ),
        block_height=2,
    )

    clock.advance_ms(MONTH_MS - 1_000)
    assert month_of(clock.now_ms()) == 1
    effect = ledger.apply(
        make_tx(
            tx_id="reconv-at-unlock",
            tx_type="reconversion",
            sender="bob",
            recipient="treasury",
            amount=100,
            created_at_ms=clock.now_ms(),
            nonce=1,
            fee_amount=3,
            net_amount=97,
        ),
        block_height=2,
    )
    assert effect.fee_amount == 3
    assert effect.net_amount == 97
    assert_conservation(ledger)


def test_monthly_index_overflow_is_refused_atomically(ledger, clock):
    max_amount = 2**63 - 1
    ledger.apply(
        mint_tx(
            clock,
            tx_id="mint-max",
            recipient="bob",
            amount=max_amount,
            nonce=1,
        ),
        block_height=0,
    )
    ledger.apply(
        make_tx(
            tx_id="b2b-max-1",
            tx_type="B2B",
            sender="bob",
            recipient="carol",
            amount=max_amount,
            created_at_ms=clock.now_ms(),
            nonce=1,
        ),
        block_height=1,
    )
    ledger.apply(
        make_tx(
            tx_id="b2b-max-2",
            tx_type="B2B",
            sender="carol",
            recipient="bob",
            amount=max_amount,
            created_at_ms=clock.now_ms(),
            nonce=1,
        ),
        block_height=2,
    )
    state_before = ledger.snapshot()
    root_before = ledger.state_root()
    overflow_tx = make_tx(
        tx_id="b2b-max-overflow",
        tx_type="B2B",
        sender="bob",
        recipient="carol",
        amount=max_amount,
        created_at_ms=clock.now_ms(),
        nonce=2,
    )
    with pytest.raises(LedgerError):
        ledger.apply(overflow_tx, block_height=3)
    assert ledger.snapshot() == state_before
    assert ledger.state_root() == root_before
    with pytest.raises(KeyError):
        ledger.receipt("b2b-max-overflow")
    assert ledger.balance("bob") == max_amount
    assert ledger.balance("carol") == 0
    assert_conservation(ledger)


def test_hostile_unhashable_type_and_role_raise_ledger_error_atomically(
    ledger, clock
):
    state_before = ledger.snapshot()
    root_before = ledger.state_root()
    tx = mint_tx(
        clock,
        tx_id="hostile-type",
        recipient="alice",
        amount=100,
        nonce=1,
    )
    object.__setattr__(tx, "type", ["mint"])
    with pytest.raises(LedgerError):
        ledger.apply(tx, block_height=0)
    assert ledger.snapshot() == state_before
    assert ledger.state_root() == root_before
    with pytest.raises(KeyError):
        ledger.receipt("hostile-type")

    with pytest.raises(LedgerError):
        ledger.register_account("x", ["merchant"])  # type: ignore[arg-type]
    assert ledger.snapshot() == state_before
    assert ledger.state_root() == root_before


def test_zero_fee_reconversion_creates_no_treasury_entry(clock):
    ledger = Ledger(clock, exit_fee_bps=0)
    ledger.register_account("bob", "merchant")
    ledger.apply(
        mint_tx(
            clock,
            tx_id="mint-free",
            recipient="bob",
            amount=100,
            nonce=1,
        ),
        block_height=0,
    )
    effect = ledger.apply(
        make_tx(
            tx_id="reconv-free",
            tx_type="reconversion",
            sender="bob",
            recipient="treasury",
            amount=100,
            created_at_ms=clock.now_ms(),
            nonce=1,
            fee_amount=0,
            net_amount=100,
        ),
        block_height=1,
    )
    assert effect.fee_amount == 0
    assert effect.net_amount == 100
    assert effect.burned_amount == 100
    assert effect.treasury_entries == ()
    assert ledger.snapshot().treasury_entries == ()
    assert ledger.balance("bob") == 0
    assert ledger.snapshot().burned_total == 100
    assert_conservation(ledger)


def test_effect_contains_treasury_entries_and_conservation_on_all_scenarios(
    ledger, clock
):
    effect = ledger.apply(
        mint_tx(clock, tx_id="m1", recipient="alice", amount=5_000_000, nonce=1,
                lock_duration_ms=1_000),
        block_height=0,
    )
    assert effect.treasury_entries == ()
    assert_conservation(ledger)

    payment = make_tx(
        tx_id="p1",
        tx_type="B2C",
        sender="alice",
        recipient="bob",
        amount=2_000_000,
        created_at_ms=clock.now_ms(),
        nonce=1,
    )
    ledger.apply(payment, block_height=1)
    assert_conservation(ledger)

    clock.advance_ms(1_000)
    reconv = make_tx(
        tx_id="r1",
        tx_type="reconversion",
        sender="bob",
        recipient="treasury",
        amount=2_000_000,
        created_at_ms=clock.now_ms(),
        nonce=1,
        fee_amount=60_000,
        net_amount=1_940_000,
    )
    effect_reconv = ledger.apply(reconv, block_height=2)
    assert effect_reconv.treasury_entries[0].amount == 60_000
    assert_conservation(ledger)
