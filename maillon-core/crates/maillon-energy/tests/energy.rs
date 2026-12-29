//! Tests TDD maillon-energy — relevés signés, séquences, doublons, batching
//! Merkle avec preuves d'inclusion, conservation, réduction on-chain ≥ 80 %,
//! resynchronisation idempotente.

use std::collections::BTreeMap;

use maillon_crypto::{canonical_encode, hash32, PublicKey, SecretKey};
use maillon_energy::{
    delta_digest, verify_batch_inclusion, EnergyApplier, EnergyBatch, EnergyError, Gateway,
    MeterDelta, MeterReading,
};
use maillon_state::{AccountId, MeterId, Payload, PayloadApplier, State};

fn meter_key(i: usize) -> SecretKey {
    SecretKey::from_seed(&[100 + i as u8; 32]).expect("seed")
}

fn gateway_key(i: usize) -> SecretKey {
    SecretKey::from_seed(&[200 + i as u8; 32]).expect("seed")
}

fn meter_pk(i: usize) -> PublicKey {
    meter_key(i).public_key()
}

fn gateway_pk(i: usize) -> PublicKey {
    gateway_key(i).public_key()
}

fn trusted() -> BTreeMap<maillon_crypto::Hash32, PublicKey> {
    [(0usize, gateway_pk(0)), (1usize, gateway_pk(1))]
        .into_iter()
        .map(|(_i, pk)| (pk.id(), pk))
        .collect()
}

fn sign_reading(key: &SecretKey, meter_id: &str, seq: u64, ts: i64, wh_in: u64, wh_out: u64) -> MeterReading {
    MeterReading::sign(meter_id, seq, ts, wh_in, wh_out, key)
}

// --------------------------------------------------------- relevés signés ---

#[test]
fn reading_signature_roundtrip_and_tamper() {
    let sk = meter_key(1);
    let pk = meter_pk(1);
    let reading = sign_reading(&sk, "m-01", 1, 1000, 120, 0);

    // Signature vérifiable sur la vue canonique signée.
    assert!(reading.verify(&pk), "relevé valide");
    assert_eq!(reading.signature.as_bytes().len(), 3309);

    // Relevé muté => rejet.
    let mut forged = reading.clone();
    forged.wh_in = forged.wh_in + 1;
    assert!(!forged.verify(&pk), "contenu muté rejeté");

    // Signature mutée => rejet.
    let mut forged_sig = reading.clone();
    let mut raw = forged_sig.signature.to_bytes();
    raw[17] ^= 0x01;
    forged_sig.signature = maillon_crypto::Signature::from_bytes(raw);
    assert!(!forged_sig.verify(&pk), "signature mutée rejetée");

    // Mauvaise clé => rejet.
    assert!(!reading.verify(&meter_pk(2)), "mauvaise clé rejetée");
}

#[test]
fn reading_encoding_is_canonical_and_deterministic() {
    let sk = meter_key(1);
    let r1 = sign_reading(&sk, "m-01", 1, 1000, 120, 0);
    let r2 = MeterReading::sign("m-01", 1, 1000, 120, 0, &sk);
    assert_eq!(canonical_encode(&r1).expect("enc1"), canonical_encode(&r2).expect("enc2"));

    // Le digest de déduplication ne dépend que du contenu comptable.
    let d1 = delta_digest(&MeterDelta {
        meter_id: MeterId("m-01".into()),
        meter_seq: 1,
        wh_in: 120,
        wh_out: 0,
    });
    let d2 = delta_digest(&MeterDelta {
        meter_id: MeterId("m-01".into()),
        meter_seq: 1,
        wh_in: 121,
        wh_out: 0,
    });
    assert_ne!(d1, d2);
}

// ------------------------------------------------------------- passerelle ---

#[test]
fn gateway_rejects_invalid_signature_and_non_increasing_seq() {
    let mut gw = Gateway::new("g-01", gateway_key(0));

    // Signature invalide : rejet immédiat.
    let mut bad = sign_reading(&meter_key(1), "m-01", 1, 1000, 100, 0);
    let mut raw = bad.signature.to_bytes();
    raw[0] ^= 0x01;
    bad.signature = maillon_crypto::Signature::from_bytes(raw);
    assert!(matches!(
        gw.accept(bad, &meter_pk(1)),
        Err(EnergyError::InvalidSignature { .. })
    ));

    // Première séquence valide.
    gw.accept(sign_reading(&meter_key(1), "m-01", 1, 1000, 100, 0), &meter_pk(1))
        .expect("seq 1");

    // Réémission avec un horodatage différent mais un contenu comptable
    // identique : idempotente (le digest est contenu-basé).
    gw.accept(sign_reading(&meter_key(1), "m-01", 1, 1010, 100, 0), &meter_pk(1))
        .expect("réémission idempotente (contenu identique)");
    // Séquence en arrière, jamais vue : rejet immédiat.
    assert!(matches!(
        gw.accept(sign_reading(&meter_key(1), "m-01", 0, 1010, 100, 0), &meter_pk(1)),
        Err(EnergyError::SequenceNotIncreasing { .. })
    ));

    // Réémission identique (resynchronisation) : acceptée sans dupliquer.
    gw.accept(sign_reading(&meter_key(1), "m-01", 1, 1000, 100, 0), &meter_pk(1))
        .expect("réémission idempotente");
    // Un contenu différent pour une séquence déjà vue : rejet.
    assert!(matches!(
        gw.accept(sign_reading(&meter_key(1), "m-01", 1, 1000, 100, 1), &meter_pk(1)),
        Err(EnergyError::ConflictingDuplicate { .. })
    ));
    gw.accept(sign_reading(&meter_key(1), "m-01", 2, 1010, 110, 0), &meter_pk(1))
        .expect("seq 2");
}

// ---------------------------------------------------------------- batches ---

fn fill_gateway(gw: &mut Gateway, meters: usize, step: u64) {
    for i in 0..meters {
        let seq = step; // chaque compteur émet un relevé par pas
        let wh_in = if i < meters / 2 { 1000 + step * 10 } else { 0 };
        let wh_out = if i < meters / 2 { 0 } else { 800 + step * 5 };
        gw.accept(
            sign_reading(&meter_key(i), &format!("m-{i:02}"), seq, (step as i64) * 900, wh_in, wh_out),
            &meter_pk(i),
        )
        .expect("relevé accepté");
    }
}

#[test]
fn one_batch_per_gateway_per_step() {
    let mut gw = Gateway::new("g-01", gateway_key(0));
    fill_gateway(&mut gw, 12, 1);

    let sealed = gw.seal_batch(1).expect("lot scellé");
    assert_eq!(sealed.batch.gateway_id, "g-01");
    assert_eq!(sealed.batch.step, 1);
    assert_eq!(sealed.batch.deltas.len(), 12);
    assert_eq!(
        sealed.batch.wh_in_total,
        sealed.batch.deltas.iter().map(|d| d.wh_in).sum::<u64>()
    );
    assert_eq!(
        sealed.batch.wh_out_total,
        sealed.batch.deltas.iter().map(|d| d.wh_out).sum::<u64>()
    );
    assert!(sealed.batch.verify(&gateway_pk(0)), "lot signé vérifiable");

    // Une seule transaction par passerelle et par pas : re-seal sans nouveaux
    // relevés => aucun lot.
    assert!(gw.seal_batch(1).is_none());
    assert!(gw.seal_batch(2).is_none(), "pas de relevés pour le pas 2");
}

#[test]
fn batch_sorted_deltas_and_deterministic_root() {
    let mut gw = Gateway::new("g-01", gateway_key(0));
    fill_gateway(&mut gw, 6, 1);
    let sealed1 = gw.seal_batch(1).expect("lot");
    let root1 = sealed1.batch.merkle_root;

    let mut gw2 = Gateway::new("g-01", gateway_key(0));
    // Insertion dans un autre ordre : la racine doit être identique (tri canonique).
    for i in (0..6).rev() {
        gw2.accept(
            sign_reading(
                &meter_key(i),
                &format!("m-{i:02}"),
                1,
                900,
                if i < 3 { 1010 } else { 0 },
                if i < 3 { 0 } else { 805 },
            ),
            &meter_pk(i),
        )
        .expect("");
    }
    let sealed2 = gw2.seal_batch(1).expect("lot");
    assert_eq!(root1, sealed2.batch.merkle_root, "tri par (meter_id, meter_seq)");
    // Deltas triés.
    let ids: Vec<String> = sealed2.batch.deltas.iter().map(|d| d.meter_id.0.clone()).collect();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted);
}

#[test]
fn inclusion_proofs_valid_for_every_reading_of_batch() {
    let mut gw = Gateway::new("g-01", gateway_key(0));
    let readings: Vec<MeterReading> = (0..12)
        .map(|i| {
            let wh_in = if i < 6 { 900 + i as u64 } else { 0 };
            let wh_out = if i < 6 { 0 } else { 700 + i as u64 };
            sign_reading(&meter_key(i), &format!("m-{i:02}"), 1, 900, wh_in, wh_out)
        })
        .collect();
    for reading in &readings {
        let idx = reading.meter_id.0[2..4].parse::<usize>().expect("index du compteur");
        gw.accept(reading.clone(), &meter_pk(idx)).expect("");
    }
    let sealed = gw.seal_batch(1).expect("lot");

    for (i, reading) in readings.iter().enumerate() {
        let proof = sealed
            .inclusion_proof(reading)
            .unwrap_or_else(|| panic!("preuve d'inclusion manquante pour {i}"));
        assert!(
            verify_batch_inclusion(&sealed.batch, reading, &proof),
            "preuve valide pour le relevé {i}"
        );
    }
}

#[test]
fn falsified_inclusion_proofs_rejected() {
    let mut gw = Gateway::new("g-01", gateway_key(0));
    fill_gateway(&mut gw, 8, 1);
    let sealed = gw.seal_batch(1).expect("lot");
    let victim = MeterReading::sign("m-00", 1, 900, 1010, 0, &meter_key(0));
    let proof = sealed.inclusion_proof(&victim).expect("preuve");

    // 1. Feuille étrangère (relevé d'un autre compteur / contenu muté).
    let stranger = MeterReading::sign("m-42", 1, 900, 999, 0, &meter_key(3));
    assert!(!verify_batch_inclusion(&sealed.batch, &stranger, &proof));

    // 2. Sibling muté.
    let mut forged_sib = proof.clone();
    forged_sib.siblings[0] = hash32(b"sibling falsifie");
    assert!(!verify_batch_inclusion(&sealed.batch, &victim, &forged_sib));

    // 3. Mauvaise racine (lot falsifié).
    let mut forged_batch = sealed.batch.clone();
    forged_batch.merkle_root = hash32(b"racine falsifiee");
    assert!(!verify_batch_inclusion(&forged_batch, &victim, &proof));

    // 4. Mauvais index.
    let mut forged_idx = proof.clone();
    forged_idx.leaf_index = forged_idx.leaf_index ^ 1;
    assert!(!verify_batch_inclusion(&sealed.batch, &victim, &forged_idx));

    // 5. leaf_count incohérent.
    let mut forged_count = proof.clone();
    forged_count.leaf_count += 1;
    assert!(!verify_batch_inclusion(&sealed.batch, &victim, &forged_count));

    // 6. Lot falsifié (delta modifié => totaux incohérents avec les deltas).
    let mut forged_delta = sealed.batch.clone();
    forged_delta.deltas[0].wh_in += 1;
    let mut state = State::genesis();
    let payload = Payload::new(canonical_encode(&forged_delta).expect("enc"));
    assert!(matches!(
        EnergyApplier::new(trusted()).apply_canonical(&mut state, &payload),
        Err(EnergyError::InvalidBatch(_))
    ));
}

// ------------------------------------------------------------- application ---

#[test]
fn applier_applies_batch_and_conserves() {
    let mut gw = Gateway::new("g-00", gateway_key(0));
    fill_gateway(&mut gw, 12, 1);
    let sealed = gw.seal_batch(1).expect("lot");

    let mut state = State::genesis();
    let payload = Payload::new(canonical_encode(&sealed.batch).expect("enc"));
    EnergyApplier::new(trusted())
        .apply_canonical(&mut state, &payload)
        .expect("lot appliqué");

    assert_eq!(state.wh_in_total(), sealed.batch.wh_in_total);
    assert_eq!(state.wh_out_total(), sealed.batch.wh_out_total);
    assert_eq!(state.stored_wh(), sealed.batch.wh_in_total - sealed.batch.wh_out_total);
    assert!(state.check_conservation().is_ok());
    // Crédit Wh par compteur producteur.
    assert_eq!(
        state.balance(&AccountId("act/m-00".into())),
        maillon_state::Wh(
            sealed
                .batch
                .deltas
                .iter()
                .find(|d| d.meter_id.0 == "m-00")
                .expect("delta")
                .wh_in
        )
    );
}

#[test]
fn applier_rejects_invalid_batch() {
    let mut gw = Gateway::new("g-00", gateway_key(0));
    fill_gateway(&mut gw, 12, 1);
    let sealed = gw.seal_batch(1).expect("lot");
    let applier = EnergyApplier::new(trusted());

    // 1. Signature de passerelle invalide.
    let mut forged = sealed.batch.clone();
    let mut raw = forged.signature.to_bytes();
    raw[5] ^= 0x01;
    forged.signature = maillon_crypto::Signature::from_bytes(raw);
    let mut state = State::genesis();
    let payload = Payload::new(canonical_encode(&forged).expect("enc"));
    assert!(matches!(
        applier.apply_canonical(&mut state, &payload),
        Err(EnergyError::InvalidSignature { .. })
    ));

    // 2. Totaux incohérents avec les deltas.
    let mut bad_totals = sealed.batch.clone();
    bad_totals.wh_in_total += 1;
    bad_totals.re_sign(&gateway_key(0));
    let payload = Payload::new(canonical_encode(&bad_totals).expect("enc"));
    assert!(matches!(
        applier.apply_canonical(&mut state, &payload),
        Err(EnergyError::InvalidBatch(_))
    ));

    // 3. Passerelle inconnue.
    let unknown = BTreeMap::new();
    let payload = Payload::new(canonical_encode(&sealed.batch).expect("enc"));
    assert!(matches!(
        EnergyApplier::new(unknown).apply_canonical(&mut state, &payload),
        Err(EnergyError::UnknownSigner(_))
    ));

    // 4. Méthode directe avec signature invalide.
    let mut forged2 = sealed.batch.clone();
    forged2.gateway_id = "g-99".into();
    assert!(
        !forged2.verify(&gateway_pk(0)),
        "lot modifié non vérifiable"
    );
    assert!(matches!(
        EnergyApplier::new(trusted()).apply_canonical(&mut state, &Payload::new(canonical_encode(&forged2).expect("enc"))),
        Err(EnergyError::InvalidSignature { .. }) | Err(EnergyError::UnknownSigner(_))
    ));
}

#[test]
fn duplicate_batch_reemission_is_idempotent() {
    let mut gw = Gateway::new("g-00", gateway_key(0));
    fill_gateway(&mut gw, 12, 1);
    let sealed = gw.seal_batch(1).expect("lot");
    let applier = EnergyApplier::new(trusted());
    let payload = Payload::new(canonical_encode(&sealed.batch).expect("enc"));

    let mut state = State::genesis();
    applier.apply_canonical(&mut state, &payload).expect("première application");
    let root_after_first = state.state_root();

    // Réémission volontaire du même paquet (resynchronisation) : idempotent.
    applier.apply_canonical(&mut state, &payload).expect("réémission acceptée");
    assert_eq!(state.state_root(), root_after_first, "aucune mutation");
    assert_eq!(state.wh_in_total(), sealed.batch.wh_in_total, "pas de double crédit");

    // Lot conflictuel : même (meter, seq), contenu différent => rejet.
    let mut conflicting = sealed.batch.clone();
    conflicting.deltas[0].wh_in += 1;
    conflicting.recompute_totals().expect("totaux vérifiés");
    conflicting.re_sign(&gateway_key(0));
    assert!(matches!(
        applier.apply_canonical(&mut state, &Payload::new(canonical_encode(&conflicting).expect("enc"))),
        Err(EnergyError::ConflictingDuplicate { .. })
    ));
    assert_eq!(state.state_root(), root_after_first);
}

#[test]
fn old_sequence_rejected_by_state() {
    // Règle explicite : un lot contenant une seq non strictement croissante
    // (jamais vue) est rejeté, un lot entièrement dupliqué est idempotent.
    let mut state = State::genesis();
    let applier = EnergyApplier::new(trusted());

    let mut gw = Gateway::new("g-00", gateway_key(0));
    fill_gateway(&mut gw, 2, 1);
    let sealed1 = gw.seal_batch(1).expect("");
    let payload1 = Payload::new(canonical_encode(&sealed1.batch).expect("enc"));
    applier.apply_payload(&mut state, &payload1).expect("pas 1");

    // Lot "ancien" jamais vu (seq <= dernière connue, contenu nouveau).
    let old = EnergyBatch::sign(
        "g-00",
        1,
        maillon_crypto::Hash32::ZERO,
        vec![MeterDelta {
            meter_id: MeterId("m-00".into()),
            meter_seq: 1,
            wh_in: 7777,
            wh_out: 0,
        }],
        7777,
        0,
        &gateway_key(0),
    );
    assert!(matches!(
        applier.apply_canonical(&mut state, &Payload::new(canonical_encode(&old).expect("enc"))),
        Err(EnergyError::ConflictingDuplicate { .. })
    ));
}

// ------------------------------------------------- réduction on-chain ≥ 80 % ---

#[test]
fn onchain_reduction_at_least_80_percent() {
    // Scénario nominal : 12 compteurs, 2 passerelles, 24 pas.
    let mut gws = [
        Gateway::new("g-00", gateway_key(0)),
        Gateway::new("g-01", gateway_key(1)),
    ];
    let mut readings_bytes = 0u64;
    let mut readings_count = 0u64;
    let mut batches = Vec::new();
    let mut batches_bytes = 0u64;

    for step in 1..=24u64 {
        for gw_idx in 0..2 {
            // 12 compteurs au total : 6 par passerelle (3 producteurs, 3 consommateurs).
            for i in 0..6 {
                let meter_id = format!("g{gw_idx}-m-{i:02}");
                let wh_in = if i < 3 { 1000 + step * 10 } else { 0 };
                let wh_out = if i < 3 { 0 } else { 800 + step * 5 };
                let reading = sign_reading(&meter_key(i), &meter_id, step, (step as i64) * 900, wh_in, wh_out);
                readings_bytes += canonical_encode(&reading).expect("enc").len() as u64;
                readings_count += 1;
                gws[gw_idx]
                    .accept(reading, &meter_pk(i))
                    .expect("relevé accepté");
            }
        }
        // Une seule transaction batchée par passerelle et par pas.
        for gw_idx in 0..2 {
            let sealed = gws[gw_idx].seal_batch(step).expect("lot");
            batches_bytes += canonical_encode(&sealed.batch).expect("enc").len() as u64;
            batches.push(sealed.batch);
        }
    }

    assert_eq!(readings_count, 288);
    assert_eq!(batches.len(), 48);

    // Réduction du nombre de transactions on-chain : 288 -> 48 = 83,3 %.
    let tx_reduction_permille =
        (1000u64.saturating_mul(288 - 48)) / 288;
    assert_eq!(tx_reduction_permille, 833);
    assert!(tx_reduction_permille >= 800, "réduction >= 80 %");

    // Réduction en octets également mesurée (les signatures ML-DSA-65
    // dominent le coût d'un relevé isolé ; le lot n'en porte qu'une).
    let byte_reduction_permille = (1000u64.saturating_mul(readings_bytes - batches_bytes)) / readings_bytes;
    assert!(byte_reduction_permille >= 800, "réduction octets {byte_reduction_permille}/1000 < 80 %");
}
