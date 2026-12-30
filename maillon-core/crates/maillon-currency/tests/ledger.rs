//! Tests du grand livre monnaie locale : mint daté, carence, FIFO et
//! découpe partielle, rejeu de nonce, atomicité des rejets, conservation
//! et déterminisme de la racine.

use maillon_crypto::{canonical_encode, SecretKey, Signature};
use maillon_currency::{
    CurrencyError, CurrencyLedger, CurrencyTx, CurrencyTxKind, Role, TrancheId, TxBody, Units,
};
use maillon_state::AccountId;

/// Clé de test : graine de 32 octets dérivée du `seed` (les graines du plan
/// — 101, 301, 401… — ne tiennent pas dans un `u8` seul, on encode en LE
/// dans les 2 premiers octets pour des clés distinctes et déterministes).
fn key(seed: u16) -> SecretKey {
    let mut bytes = [0u8; 32];
    bytes[..2].copy_from_slice(&seed.to_le_bytes());
    SecretKey::from_seed(&bytes).expect("clé")
}

/// Instant de référence du scénario (ms, epoch Unix).
const T0: i64 = 1_700_000_000_000;
/// Carence de 30 jours (ms).
const LOCK_MS: i64 = 30 * 86_400_000;
const UN_JOUR_MS: i64 = 86_400_000;

fn acc(name: &str) -> AccountId {
    AccountId(name.into())
}

fn ledger() -> CurrencyLedger {
    let mut l = CurrencyLedger::genesis(300).expect("genesis");
    l.add_account(acc("assoc"), Role::Association, key(101).public_key())
        .expect("add assoc");
    l.add_account(acc("citoyen-1"), Role::Citizen, key(301).public_key())
        .expect("add citoyen-1");
    l.add_account(acc("citoyen-2"), Role::Citizen, key(302).public_key())
        .expect("add citoyen-2");
    l.add_account(acc("commercant-1"), Role::Merchant, key(401).public_key())
        .expect("add commercant-1");
    l
}

/// Transaction signée par le compte `from` avec le nonce courant du grand
/// livre (les tests signent toujours au nonce exact attendu).
fn signed(
    l: &CurrencyLedger,
    from: &str,
    seed: u16,
    created_at_ms: i64,
    kind: CurrencyTxKind,
) -> CurrencyTx {
    let nonce = l.next_nonce(&acc(from)).expect("nonce du compte");
    let body = TxBody {
        from: acc(from),
        kind,
        created_at_ms,
        nonce,
    };
    CurrencyTx::sign(body, &key(seed))
}

fn mint_tx(l: &CurrencyLedger, to: &str, amount: Units, lock_duration_ms: i64, at: i64) -> CurrencyTx {
    signed(
        l,
        "assoc",
        101,
        at,
        CurrencyTxKind::Mint {
            to: acc(to),
            amount,
            lock_duration_ms,
        },
    )
}

#[test]
fn mint_creates_dated_tranche() {
    let mut l = ledger();
    let tx = mint_tx(&l, "citoyen-1", Units(20_000_000), LOCK_MS, T0);
    let effect = l.apply_tx(&tx, T0).expect("mint");
    assert_eq!(effect.tx_id, tx.tx_id());
    assert_eq!(l.balance(&acc("citoyen-1")), Units(20_000_000));
    let tranches = l.tranches(&acc("citoyen-1")).expect("tranches");
    assert_eq!(tranches.len(), 1);
    assert_eq!(tranches[0].id, TrancheId(format!("{}:0", tx.tx_id().0)));
    assert_eq!(tranches[0].amount, Units(20_000_000));
    assert_eq!(tranches[0].minted_at_ms, T0);
    assert_eq!(tranches[0].unlock_at_ms, T0 + 2_592_000_000);
    assert_eq!(tranches[0].origin_tx_id, tx.tx_id());
    assert_eq!(l.minted_total(), 20_000_000);
    assert!(l.check_conservation().is_ok());
}

#[test]
fn mint_requires_association_role() {
    let mut l = ledger();
    let tx = signed(
        &l,
        "citoyen-1",
        301,
        T0,
        CurrencyTxKind::Mint {
            to: acc("citoyen-2"),
            amount: Units(1_000_000),
            lock_duration_ms: LOCK_MS,
        },
    );
    let err = l.apply_tx(&tx, T0).unwrap_err();
    assert_eq!(err, CurrencyError::UnauthorizedMint("citoyen-1".into()));
    assert_eq!(l.balance(&acc("citoyen-2")), Units(0), "solde inchangé");
    assert_eq!(l.minted_total(), 0);
}

#[test]
fn transfer_before_unlock_is_accepted_and_keeps_metadata() {
    let mut l = ledger();
    let mint = mint_tx(&l, "citoyen-1", Units(20_000_000), LOCK_MS, T0);
    l.apply_tx(&mint, T0).expect("mint");
    let source_id = TrancheId(format!("{}:0", mint.tx_id().0));

    let transfer = signed(
        &l,
        "citoyen-1",
        301,
        T0 + 1_000,
        CurrencyTxKind::Transfer {
            to: acc("commercant-1"),
            amount: Units(6_000_000),
        },
    );
    let effect = l.apply_tx(&transfer, T0 + 1_000).expect("transfer");
    assert_eq!(effect.spent_tranche_ids, vec![source_id.clone()]);
    assert_eq!(l.balance(&acc("commercant-1")), Units(6_000_000));

    // Le destinataire reçoit une tranche avec les métadonnées d'origine.
    let outs = l.tranches(&acc("commercant-1")).expect("tranches commerçant");
    assert_eq!(outs.len(), 1);
    assert_eq!(outs[0].id, TrancheId(format!("{}:out:0", transfer.tx_id().0)));
    assert_eq!(outs[0].amount, Units(6_000_000));
    assert_eq!(outs[0].minted_at_ms, T0, "minted_at_ms d'origine");
    assert_eq!(outs[0].unlock_at_ms, T0 + LOCK_MS, "unlock_at_ms d'origine");
    assert_eq!(outs[0].origin_tx_id, mint.tx_id(), "origin_tx_id d'origine");

    // Reliquat chez l'émetteur : même métadonnées, id "{source}:rest:{tx_id}".
    let rest = l.tranches(&acc("citoyen-1")).expect("tranches citoyen");
    assert_eq!(rest.len(), 1);
    assert_eq!(
        rest[0].id,
        TrancheId(format!("{}:rest:{}", source_id.0, transfer.tx_id().0))
    );
    assert_eq!(rest[0].amount, Units(14_000_000));
    assert_eq!(rest[0].minted_at_ms, T0);
    assert_eq!(rest[0].unlock_at_ms, T0 + LOCK_MS);
    assert_eq!(rest[0].origin_tx_id, mint.tx_id());
    assert!(l.check_conservation().is_ok());
}

#[test]
fn reconvert_before_unlock_is_locked() {
    let mut l = ledger();
    let mint = mint_tx(&l, "citoyen-1", Units(20_000_000), LOCK_MS, T0);
    l.apply_tx(&mint, T0).expect("mint");

    let tx = signed(
        &l,
        "citoyen-1",
        301,
        T0 + 1_000,
        CurrencyTxKind::Reconvert { amount: Units(5_000_000) },
    );
    let err = l.apply_tx(&tx, T0 + 1_000).unwrap_err();
    assert_eq!(
        err,
        CurrencyError::LockedBalance { eligible: 0, requested: 5_000_000 }
    );
    // Aucune mutation : conservation et total intacts.
    assert_eq!(l.balance(&acc("citoyen-1")), Units(20_000_000));
    assert_eq!(l.burned_total(), 0);
}

#[test]
fn reconvert_after_unlock_applies_fee() {
    // Partie 1 : 6 MDS chez le commerçant (déblocage à T0 + LOCK_MS).
    let mut l = ledger();
    let mint = mint_tx(&l, "citoyen-1", Units(20_000_000), LOCK_MS, T0);
    l.apply_tx(&mint, T0).expect("mint");
    let transfer = signed(
        &l,
        "citoyen-1",
        301,
        T0 + 1_000,
        CurrencyTxKind::Transfer {
            to: acc("commercant-1"),
            amount: Units(6_000_000),
        },
    );
    l.apply_tx(&transfer, T0 + 1_000).expect("transfer");

    let now = T0 + LOCK_MS + 1;
    let reconvert = signed(
        &l,
        "commercant-1",
        401,
        now,
        CurrencyTxKind::Reconvert { amount: Units(5_000_000) },
    );
    let effect = l.apply_tx(&reconvert, now).expect("reconvert");
    assert_eq!(effect.fee, Units(150_000));
    assert_eq!(effect.net, Units(4_850_000));
    assert_eq!(effect.burned, Units(5_000_000));
    assert_eq!(l.fees_total(), 150_000);
    assert_eq!(l.simulated_exit_total(), 4_850_000);
    assert_eq!(l.burned_total(), 5_000_000);
    assert_eq!(l.reconverted_gross_total(), 5_000_000);
    assert!(l.check_conservation().is_ok());

    // Vecteur P0 : 12 500 000 débloqués => fee 375 000, net 12 125 000.
    let mut l2 = CurrencyLedger::genesis(300).expect("genesis");
    l2.add_account(acc("assoc"), Role::Association, key(101).public_key())
        .expect("add assoc");
    l2.add_account(acc("commercant-1"), Role::Merchant, key(401).public_key())
        .expect("add commercant-1");
    let mint2 = mint_tx(&l2, "commercant-1", Units(12_500_000), 0, T0);
    l2.apply_tx(&mint2, T0).expect("mint 12,5 MDS");
    let now2 = T0 + 1;
    let reconvert2 = signed(
        &l2,
        "commercant-1",
        401,
        now2,
        CurrencyTxKind::Reconvert { amount: Units(12_500_000) },
    );
    let effect2 = l2.apply_tx(&reconvert2, now2).expect("reconvert P0");
    assert_eq!(effect2.fee, Units(375_000));
    assert_eq!(effect2.net, Units(12_125_000));
    assert!(l2.check_conservation().is_ok());
}

#[test]
fn fifo_selection_and_partial_split() {
    let mut l = ledger();
    // Tranche 1 : 10 MDS débloquée dès T0 ; tranche 2 : 20 MDS débloquée à T0 + 1 jour.
    let mint_a = mint_tx(&l, "citoyen-1", Units(10_000_000), 0, T0);
    l.apply_tx(&mint_a, T0).expect("mint A");
    let mint_b = mint_tx(&l, "citoyen-1", Units(20_000_000), UN_JOUR_MS, T0);
    l.apply_tx(&mint_b, T0).expect("mint B");
    let id_a = TrancheId(format!("{}:0", mint_a.tx_id().0));
    let id_b = TrancheId(format!("{}:0", mint_b.tx_id().0));

    let now = T0 + UN_JOUR_MS;
    let transfer = signed(
        &l,
        "citoyen-1",
        301,
        now,
        CurrencyTxKind::Transfer {
            to: acc("commercant-1"),
            amount: Units(15_000_000),
        },
    );
    let effect = l.apply_tx(&transfer, now).expect("transfer");
    // FIFO : la tranche A (débloquée la première) entière, puis 5 de la B.
    assert_eq!(effect.spent_tranche_ids.len(), 2);
    assert_eq!(effect.spent_tranche_ids[0], id_a);
    assert_eq!(effect.spent_tranche_ids[1], id_b);

    let outs = l.tranches(&acc("commercant-1")).expect("tranches commerçant");
    assert_eq!(outs.len(), 2);
    assert_eq!(outs[0].id, TrancheId(format!("{}:out:0", transfer.tx_id().0)));
    assert_eq!(outs[0].amount, Units(10_000_000));
    assert_eq!(outs[0].unlock_at_ms, T0, "métadonnée de la tranche A");
    assert_eq!(outs[1].id, TrancheId(format!("{}:out:1", transfer.tx_id().0)));
    assert_eq!(outs[1].amount, Units(5_000_000));
    assert_eq!(outs[1].unlock_at_ms, T0 + UN_JOUR_MS, "métadonnée de la tranche B");

    let rest = l.tranches(&acc("citoyen-1")).expect("tranches citoyen");
    assert_eq!(rest.len(), 1);
    assert_eq!(
        rest[0].id,
        TrancheId(format!("{}:rest:{}", id_b.0, transfer.tx_id().0))
    );
    assert_eq!(rest[0].amount, Units(15_000_000));
    assert_eq!(rest[0].unlock_at_ms, T0 + UN_JOUR_MS, "même unlock_at_ms");
    assert_eq!(rest[0].minted_at_ms, T0);
    assert!(l.check_conservation().is_ok());
}

#[test]
fn nonce_replay_is_rejected() {
    let mut l = ledger();
    let tx = mint_tx(&l, "citoyen-1", Units(20_000_000), LOCK_MS, T0);
    l.apply_tx(&tx, T0).expect("première application");
    let before = canonical_encode(&l).expect("encodage du grand livre");

    let err = l.apply_tx(&tx, T0).unwrap_err();
    assert_eq!(err, CurrencyError::NonceMismatch { expected: 1, got: 0 });

    let after = canonical_encode(&l).expect("encodage du grand livre");
    assert_eq!(before, after, "rejeu sans mutation");
    assert_eq!(l.balance(&acc("citoyen-1")), Units(20_000_000));
}

#[test]
fn invalid_txs_are_atomic() {
    let mut l = ledger();
    let mint = mint_tx(&l, "citoyen-1", Units(20_000_000), LOCK_MS, T0);
    l.apply_tx(&mint, T0).expect("mint");
    let root_before = l.ledger_root();
    let now = T0 + 1_000;

    // 1. signature altérée
    let valid = signed(
        &l,
        "citoyen-1",
        301,
        now,
        CurrencyTxKind::Transfer {
            to: acc("commercant-1"),
            amount: Units(1_000_000),
        },
    );
    let mut sig_bytes = valid.signature.to_bytes();
    sig_bytes[0] ^= 0xff;
    let tampered = CurrencyTx {
        body: valid.body.clone(),
        signature: Signature::from_bytes(sig_bytes),
    };
    assert!(matches!(l.apply_tx(&tampered, now), Err(CurrencyError::InvalidSignature)));

    // 2. destinataire inconnu
    let tx = signed(
        &l,
        "citoyen-1",
        301,
        now,
        CurrencyTxKind::Transfer {
            to: acc("inconnu"),
            amount: Units(1_000_000),
        },
    );
    assert_eq!(
        l.apply_tx(&tx, now).unwrap_err(),
        CurrencyError::UnknownAccount("inconnu".into())
    );

    // 3. auto-transfert
    let tx = signed(
        &l,
        "citoyen-1",
        301,
        now,
        CurrencyTxKind::Transfer {
            to: acc("citoyen-1"),
            amount: Units(1_000_000),
        },
    );
    assert_eq!(l.apply_tx(&tx, now).unwrap_err(), CurrencyError::SelfTransfer);

    // 4. montant nul
    let tx = signed(
        &l,
        "citoyen-1",
        301,
        now,
        CurrencyTxKind::Transfer {
            to: acc("commercant-1"),
            amount: Units(0),
        },
    );
    assert_eq!(l.apply_tx(&tx, now).unwrap_err(), CurrencyError::ZeroAmount);

    // 5. solde insuffisant (total 20 MDS < 21 MDS)
    let tx = signed(
        &l,
        "citoyen-1",
        301,
        now,
        CurrencyTxKind::Transfer {
            to: acc("commercant-1"),
            amount: Units(21_000_000),
        },
    );
    assert_eq!(
        l.apply_tx(&tx, now).unwrap_err(),
        CurrencyError::InsufficientBalance {
            available: 20_000_000,
            requested: 21_000_000
        }
    );

    // 6. rôle non autorisé pour le mint
    let tx = signed(
        &l,
        "citoyen-1",
        301,
        now,
        CurrencyTxKind::Mint {
            to: acc("citoyen-2"),
            amount: Units(1_000_000),
            lock_duration_ms: LOCK_MS,
        },
    );
    let err = l.apply_tx(&tx, now).unwrap_err();
    assert_eq!(
        err,
        CurrencyError::UnauthorizedMint("citoyen-1".into())
    );

    // 7. carence : reconversion avant déblocage
    let tx = signed(
        &l,
        "citoyen-1",
        301,
        now,
        CurrencyTxKind::Reconvert { amount: Units(5_000_000) },
    );
    assert_eq!(
        l.apply_tx(&tx, now).unwrap_err(),
        CurrencyError::LockedBalance { eligible: 0, requested: 5_000_000 }
    );

    assert_eq!(l.ledger_root(), root_before, "tous les rejets sont atomiques");
    assert!(l.check_conservation().is_ok());
}

#[test]
fn transfer_self_is_rejected() {
    let mut l = ledger();
    let mint = mint_tx(&l, "citoyen-1", Units(20_000_000), LOCK_MS, T0);
    l.apply_tx(&mint, T0).expect("mint");
    let tx = signed(
        &l,
        "citoyen-1",
        301,
        T0 + 1_000,
        CurrencyTxKind::Transfer {
            to: acc("citoyen-1"),
            amount: Units(1_000_000),
        },
    );
    assert_eq!(l.apply_tx(&tx, T0 + 1_000).unwrap_err(), CurrencyError::SelfTransfer);
}

#[test]
fn unknown_accounts_rejected() {
    let mut l = ledger();
    // émetteur inconnu (corps construit sans lookup de nonce)
    let body = TxBody {
        from: acc("fantome"),
        kind: CurrencyTxKind::Reconvert { amount: Units(1_000_000) },
        created_at_ms: T0,
        nonce: 0,
    };
    let tx = CurrencyTx::sign(body, &key(302));
    let err = l.apply_tx(&tx, T0).unwrap_err();
    assert!(matches!(
        err,
        CurrencyError::UnknownAccount(ref who) if who == "fantome"
    ));
    // destinataire inconnu
    let mint = mint_tx(&l, "citoyen-1", Units(20_000_000), LOCK_MS, T0);
    l.apply_tx(&mint, T0).expect("mint");
    let tx = signed(
        &l,
        "citoyen-1",
        301,
        T0 + 1_000,
        CurrencyTxKind::Transfer {
            to: acc("inconnu"),
            amount: Units(1_000_000),
        },
    );
    let err = l.apply_tx(&tx, T0 + 1_000).unwrap_err();
    assert!(matches!(
        err,
        CurrencyError::UnknownAccount(ref who) if who == "inconnu"
    ));
}

#[test]
fn duplicate_account_rejected() {
    let mut l = ledger();
    let err = l
        .add_account(acc("assoc"), Role::Association, key(101).public_key())
        .unwrap_err();
    assert!(matches!(err, CurrencyError::DuplicateAccount(ref who) if who == "assoc"));
}

#[test]
fn conservation_and_root_determinism() {
    let build = || -> CurrencyLedger {
        let mut l = ledger();
        l.apply_tx(&mint_tx(&l, "citoyen-1", Units(12_500_000), 0, T0), T0)
            .expect("mint");
        let transfer = signed(
            &l,
            "citoyen-1",
            301,
            T0 + 1_000,
            CurrencyTxKind::Transfer {
                to: acc("commercant-1"),
                amount: Units(6_000_000),
            },
        );
        l.apply_tx(&transfer, T0 + 1_000).expect("transfer");
        let reconvert = signed(
            &l,
            "commercant-1",
            401,
            T0 + 2_000,
            CurrencyTxKind::Reconvert { amount: Units(2_500_000) },
        );
        l.apply_tx(&reconvert, T0 + 2_000).expect("reconvert");
        l
    };
    let a = build();
    let b = build();
    assert_eq!(a.ledger_root(), b.ledger_root(), "racine déterministe");
    assert!(a.check_conservation().is_ok());
    assert!(b.check_conservation().is_ok());

    // Tout échec laisse la racine strictement identique.
    let mut c = build();
    let root = c.ledger_root();
    let bad = signed(
        &c,
        "citoyen-1",
        301,
        T0 + 3_000,
        CurrencyTxKind::Transfer {
            to: acc("inconnu"),
            amount: Units(1_000_000),
        },
    );
    assert!(c.apply_tx(&bad, T0 + 3_000).is_err());
    assert_eq!(c.ledger_root(), root);
}
