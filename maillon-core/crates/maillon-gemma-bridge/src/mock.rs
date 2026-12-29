//! [`MockPlanner`] — mock LLM **déterministe** : décisions scriptées par
//! scénario (aucun hasard, aucun appel réseau), conformes au format de
//! décision réel (JSON [`Action`]). C'est lui qui est utilisé en
//! `--dry-run` pour la CI.

use crate::error::BridgeError;
use crate::planner::{Action, Planner, ScenarioState};

/// Planner mock : séquence d'actions fixée à la construction, rejouée
/// identiquement à chaque exécution (même commandes, même ordre).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockPlanner {
    script: Vec<Action>,
}

impl MockPlanner {
    /// Script déterministe d'un scénario. `bft_target_blocks` fixe la charge
    /// du scénario BFT (défaut raisonnable : 24, cf. `ScenarioSpec`).
    pub fn for_scenario(scenario: &str, bft_target_blocks: u64) -> Result<Self, BridgeError> {
        let script = match scenario {
            "load-ramp" => vec![
                Action::run(
                    "energy-isolated",
                    &[],
                    "montée en charge : 12 compteurs, 2 passerelles, 24 pas de 15 min en un \
                     run ; vérifier conservation stricte et réduction on-chain >= 80 %",
                ),
                Action::finish("scénario de montée en charge terminé"),
            ],
            "gateway-outage-resync" => vec![
                Action::run(
                    "energy-isolated",
                    &[],
                    "coupure passerelle 2 pas (pas 10-11) puis resynchronisation avec \
                     réémission volontaire ; vérifier outage_steps_missed, resync et \
                     idempotence (duplicates_ignored)",
                ),
                Action::finish("scénario coupure/resync terminé"),
            ],
            "bft-node-failover" => vec![
                Action::run(
                    "energy-bft",
                    &["--target-blocks", &bft_target_blocks.to_string()],
                    "panne/reprise nœud BFT : 4 vrais nœuds Malachite (le pont fixe \
                     --nodes 4), coupure 3/4, gel 2/4, reprise ValueSync ; vérifier \
                     phases et finalisation par tous",
                ),
                Action::finish("scénario BFT terminé"),
            ],
            "validator-rotation" => vec![
                Action::run(
                    "validator-rotation",
                    &[],
                    "rotation réelle V7 -> V8 par epoch (multisig 5 signatures sur 7 \
                     actifs) ; vérifier epoch+1, rejet de V_old, admission de V_new et \
                     continuité des blocs",
                ),
                Action::finish("scénario de rotation terminé"),
            ],
            other => {
                return Err(BridgeError::IncoherentAction(format!(
                    "scénario inconnu : {other}"
                )))
            }
        };
        Ok(MockPlanner { script })
    }

    /// Nombre d'étapes `run` du script (utile aux tests).
    pub fn run_steps(&self) -> usize {
        self.script.iter().filter(|a| a.action == "run").count()
    }
}

impl Planner for MockPlanner {
    fn next_action(&mut self, state: &ScenarioState) -> Result<Action, BridgeError> {
        // Déterministe : au-delà du script, toujours `finish` (jamais de
        // rehasard, jamais de boucle).
        Ok(self
            .script
            .get(state.step)
            .cloned()
            .unwrap_or_else(|| Action::finish("script épuisé : fin du scénario")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::planner::ScenarioState;

    #[test]
    fn mock_planner_is_deterministic_for_every_scenario() {
        for scenario in [
            "load-ramp",
            "gateway-outage-resync",
            "bft-node-failover",
            "validator-rotation",
        ] {
            let mut first = MockPlanner::for_scenario(scenario, 24).expect("scénario connu");
            let mut second = MockPlanner::for_scenario(scenario, 24).expect("scénario connu");
            let mut state = ScenarioState {
                scenario: scenario.to_string(),
                ..ScenarioState::default()
            };
            // Première action identique, JSON stable.
            let a = first.next_action(&state).expect("action");
            let b = second.next_action(&state).expect("action");
            assert_eq!(a, b);
            assert_eq!(a.decision_json(), b.decision_json());
            assert_eq!(a.action, "run");
            // Ensuite : toujours `finish`, exactement.
            state.step += 1;
            assert_eq!(
                first.next_action(&state).expect("action").action,
                "finish"
            );
            assert_eq!(
                first.next_action(&state).expect("action"),
                second.next_action(&state).expect("action")
            );
        }
    }

    #[test]
    fn mock_planner_rejects_unknown_scenario_without_panic() {
        let error = MockPlanner::for_scenario("inconnu", 24).expect_err("scénario inconnu");
        assert_eq!(error.kind(), "incoherent-action");
    }

    #[test]
    fn mock_planner_bft_target_blocks_is_scripted() {
        let planner = MockPlanner::for_scenario("bft-node-failover", 32).expect("bft");
        assert!(planner.script[0].args.contains(&"32".to_string()));
    }
}
