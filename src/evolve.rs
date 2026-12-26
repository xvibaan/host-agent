//! Built-in Self-Evolution Evaluator (upgrades `hermes-agent-self-evolution` into pure Rust).
//!
//! Compares a baseline skill/prompt against a candidate revision on held-out test cases.
//! Enforces a strict **zero-regression invariant**: a candidate earns promotion ONLY if it
//! improves total passes AND breaks zero previously passing held-out cases.

#[derive(Debug, Clone)]
pub struct HoldoutCase {
    pub id: String,
    pub required_substrings: Vec<String>,
    pub forbidden_substrings: Vec<String>,
    pub max_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvolutionReport {
    pub total_cases: usize,
    pub baseline_passed: usize,
    pub candidate_passed: usize,
    pub regressions: Vec<String>,
    pub improvements: Vec<String>,
    pub approved_for_apply: bool,
}

pub fn evaluate_candidate(
    baseline_output: &str,
    candidate_output: &str,
    cases: &[HoldoutCase],
) -> EvolutionReport {
    let mut baseline_passed = 0usize;
    let mut candidate_passed = 0usize;
    let mut regressions = Vec::new();
    let mut improvements = Vec::new();

    for case in cases {
        let base_ok = check_case(baseline_output, case);
        let cand_ok = check_case(candidate_output, case);
        if base_ok {
            baseline_passed += 1;
        }
        if cand_ok {
            candidate_passed += 1;
        }
        if base_ok && !cand_ok {
            regressions.push(case.id.clone());
        } else if !base_ok && cand_ok {
            improvements.push(case.id.clone());
        }
    }

    let approved_for_apply = regressions.is_empty() && candidate_passed > baseline_passed;
    EvolutionReport {
        total_cases: cases.len(),
        baseline_passed,
        candidate_passed,
        regressions,
        improvements,
        approved_for_apply,
    }
}

fn check_case(output: &str, case: &HoldoutCase) -> bool {
    if output.len() > case.max_bytes {
        return false;
    }
    let req_ok = case
        .required_substrings
        .iter()
        .all(|r| output.contains(r.as_str()));
    let forb_ok = case
        .forbidden_substrings
        .iter()
        .all(|f| !output.contains(f.as_str()));
    req_ok && forb_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approves_gain_and_blocks_regression() {
        let cases = vec![
            HoldoutCase {
                id: "c1-format".to_string(),
                required_substrings: vec!["```".to_string()],
                forbidden_substrings: vec!["sk-".to_string()],
                max_bytes: 200,
            },
            HoldoutCase {
                id: "c2-has-tests".to_string(),
                required_substrings: vec!["cargo test".to_string()],
                forbidden_substrings: vec![],
                max_bytes: 200,
            },
        ];

        let base = "Run ```rust```";
        let better = "Run ```rust``` and cargo test";
        let report = evaluate_candidate(base, better, &cases);
        assert!(report.approved_for_apply);
        assert_eq!(report.improvements, vec!["c2-has-tests"]);

        // Candidate that exceeds size limit causes regression on c1 -> rejected!
        let bloated = format!("{} {}", better, "x".repeat(250));
        let reg_report = evaluate_candidate(base, &bloated, &cases);
        assert!(!reg_report.approved_for_apply);
        assert_eq!(reg_report.regressions, vec!["c1-format"]);
    }
}
