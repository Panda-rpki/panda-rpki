// Resource constraint parser and interval-index tests.

use super::{IntervalIndex, IntervalLookup, TaConstraints, TaConstraintsByTal};

fn parse(body: &str) -> TaConstraints {
    TaConstraints::parse("test.constraints".into(), body).expect("parse constraints")
}

fn indexed_ipv4_rules(action: &str, count: usize) -> String {
    (0..count)
        .map(|index| format!("{action} 10.{}.0.0/16\n", index * 2))
        .collect()
}

fn indexed_ipv6_rules(action: &str, count: usize) -> String {
    (0..count)
        .map(|index| format!("{action} 2001:db8:{}::/48\n", index * 2))
        .collect()
}

fn indexed_asn_rules(action: &str, count: usize) -> String {
    (0..count)
        .map(|index| format!("{action} {}\n", 65000 + index * 2))
        .collect()
}

fn non_adjacent_ipv4_deny_rules(count: usize) -> String {
    (0..count)
        .map(|index| {
            let value = index * 2;
            format!("deny 10.{}.{}.0/24\n", value / 256, value % 256)
        })
        .collect()
}

#[test]
fn deny_has_precedence_and_unlisted_resources_are_denied() {
    let constraints = parse("allow 192.0.2.0/24\ndeny 192.0.2.128/25\n");
    assert!(
        constraints
            .allow_v4
            .fully_covers(&super::parse_ip_interval("192.0.2.0/25").unwrap())
    );
    assert!(
        constraints
            .deny_v4
            .iter()
            .any(|entry| entry.overlaps(&super::parse_ip_interval("192.0.2.128/25").unwrap()))
    );
    assert!(
        !constraints
            .allow_v4
            .fully_covers(&super::parse_ip_interval("198.51.100.0/24").unwrap())
    );
}

#[test]
fn same_list_overlap_warns_and_normalizes() {
    let constraints = parse("allow 10.0.0.0/8\nallow 10.1.0.0/16\n");
    assert_eq!(constraints.allow_v4.len(), 1);
    assert_eq!(constraints.warnings.len(), 1);
    assert!(constraints.warnings[0].contains("overlap"));
}

#[test]
fn adjacent_allow_ranges_cover_one_interval() {
    let constraints = parse("allow 64496 - 64500\nallow 64501 - 64511\n");
    assert!(
        constraints
            .allow_asn
            .fully_covers(&super::parse_as_interval("64496 - 64511").unwrap())
    );
}

#[test]
fn interval_index_uses_linear_for_at_most_ten_and_tree_above_ten() {
    for count in [0, 1, 9, 10] {
        let constraints = parse(&indexed_ipv4_rules("deny", count));
        assert_eq!(constraints.deny_v4.len(), count);
        assert!(!constraints.deny_v4.uses_tree(), "count={count}");
    }

    let constraints = parse(&indexed_ipv4_rules("deny", 11));
    assert_eq!(constraints.deny_v4.len(), 11);
    assert!(constraints.deny_v4.uses_tree());
}

#[test]
fn tree_ip_queries_match_linear_reference() {
    let body = format!(
        "{}{}",
        indexed_ipv4_rules("allow", 11),
        indexed_ipv4_rules("deny", 11)
    );
    let constraints = parse(&body);
    assert!(constraints.allow_v4.uses_tree());
    assert!(constraints.deny_v4.uses_tree());

    let linear_allow = IntervalIndex {
        rules: constraints.allow_v4.rules.clone(),
        lookup: IntervalLookup::Linear,
    };
    let linear_deny = IntervalIndex {
        rules: constraints.deny_v4.rules.clone(),
        lookup: IntervalLookup::Linear,
    };
    let targets = [
        super::parse_ip_interval("10.0.0.0/16").unwrap(),
        super::parse_ip_interval("10.0.1.0/24").unwrap(),
        super::parse_ip_interval("10.1.0.0/16").unwrap(),
        super::parse_ip_interval("10.20.0.0/16").unwrap(),
        super::parse_ip_interval("10.21.0.0/16").unwrap(),
        super::parse_ip_interval("10.0.0.0 - 10.2.255.255").unwrap(),
        super::parse_ip_interval("9.0.0.0/8").unwrap(),
        super::parse_ip_interval("11.0.0.0/8").unwrap(),
    ];
    for target in targets {
        assert_eq!(
            constraints.allow_v4.any_overlaps(&target),
            linear_allow.any_overlaps(&target),
            "allow overlap for {target}"
        );
        assert_eq!(
            constraints.allow_v4.fully_covers(&target),
            linear_allow.fully_covers(&target),
            "allow coverage for {target}"
        );
        assert_eq!(
            constraints.deny_v4.any_overlaps(&target),
            linear_deny.any_overlaps(&target),
            "deny overlap for {target}"
        );
    }
}

#[test]
fn tree_ipv6_queries_match_linear_reference() {
    let body = format!(
        "{}{}",
        indexed_ipv6_rules("allow", 11),
        indexed_ipv6_rules("deny", 11)
    );
    let constraints = parse(&body);
    assert!(constraints.allow_v6.uses_tree());
    assert!(constraints.deny_v6.uses_tree());

    let linear_allow = IntervalIndex {
        rules: constraints.allow_v6.rules.clone(),
        lookup: IntervalLookup::Linear,
    };
    let linear_deny = IntervalIndex {
        rules: constraints.deny_v6.rules.clone(),
        lookup: IntervalLookup::Linear,
    };
    let targets = [
        super::parse_ip_interval("2001:db8:0::/48").unwrap(),
        super::parse_ip_interval("2001:db8:1::/64").unwrap(),
        super::parse_ip_interval("2001:db8:2::/48").unwrap(),
        super::parse_ip_interval("2001:db8:20::/48").unwrap(),
        super::parse_ip_interval("2001:db8:21::/48").unwrap(),
        super::parse_ip_interval("2001:db8:0:: - 2001:db8:2:ffff:ffff:ffff:ffff:ffff").unwrap(),
        super::parse_ip_interval("2001:db7::/32").unwrap(),
        super::parse_ip_interval("2001:db9::/32").unwrap(),
    ];
    for target in targets {
        assert_eq!(
            constraints.allow_v6.any_overlaps(&target),
            linear_allow.any_overlaps(&target),
            "allow overlap for {target}"
        );
        assert_eq!(
            constraints.allow_v6.fully_covers(&target),
            linear_allow.fully_covers(&target),
            "allow coverage for {target}"
        );
        assert_eq!(
            constraints.deny_v6.any_overlaps(&target),
            linear_deny.any_overlaps(&target),
            "deny overlap for {target}"
        );
    }
}

#[test]
fn tree_asn_queries_match_linear_reference() {
    let body = format!(
        "{}{}",
        indexed_asn_rules("allow", 11),
        indexed_asn_rules("deny", 11)
    );
    let constraints = parse(&body);
    assert!(constraints.allow_asn.uses_tree());
    assert!(constraints.deny_asn.uses_tree());

    let linear_allow = IntervalIndex {
        rules: constraints.allow_asn.rules.clone(),
        lookup: IntervalLookup::Linear,
    };
    let linear_deny = IntervalIndex {
        rules: constraints.deny_asn.rules.clone(),
        lookup: IntervalLookup::Linear,
    };
    let targets = [
        super::AsInterval::new(65000, 65000),
        super::AsInterval::new(65001, 65001),
        super::AsInterval::new(65000, 65002),
        super::AsInterval::new(65020, 65020),
        super::AsInterval::new(65021, 65021),
        super::AsInterval::new(64999, 65000),
    ];
    for target in targets {
        assert_eq!(
            constraints.allow_asn.any_overlaps(&target),
            linear_allow.any_overlaps(&target),
            "allow overlap for {target}"
        );
        assert_eq!(
            constraints.allow_asn.fully_covers(&target),
            linear_allow.fully_covers(&target),
            "allow coverage for {target}"
        );
        assert_eq!(
            constraints.deny_asn.any_overlaps(&target),
            linear_deny.any_overlaps(&target),
            "deny overlap for {target}"
        );
    }
}

#[test]
fn index_equality_and_debug_ignore_derived_lookup() {
    let constraints = parse(&indexed_ipv4_rules("deny", 11));
    let tree = constraints.deny_v4.clone();
    let linear = IntervalIndex {
        rules: tree.rules.clone(),
        lookup: IntervalLookup::Linear,
    };
    assert_eq!(tree, linear);
    assert_eq!(format!("{tree:?}"), format!("{linear:?}"));
}

#[test]
fn adjacent_file_is_discovered_by_tal_stem() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let tal_path = dir.path().join("example.tal");
    std::fs::write(&tal_path, "placeholder").expect("write TAL");
    std::fs::write(
        tal_path.with_extension("constraints"),
        "allow 192.0.2.0/24\n",
    )
    .expect("write constraints");
    let inputs = vec![crate::scheduler::types::TalInputSpec::from_file_path(
        tal_path,
    )];
    let loaded = TaConstraintsByTal::load_for_tals(&inputs, &[]).expect("load constraints");
    assert!(loaded.for_tal("example").is_some());
    let first = loaded
        .shared_for_tal("example")
        .expect("shared constraints snapshot");
    let second = loaded
        .shared_for_tal("example")
        .expect("shared constraints snapshot");
    assert!(std::sync::Arc::ptr_eq(&first, &second));
}

#[test]
fn shared_snapshots_remain_tal_specific() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let tal_a = dir.path().join("alpha.tal");
    let tal_b = dir.path().join("bravo.tal");
    std::fs::write(&tal_a, "placeholder").expect("write alpha TAL");
    std::fs::write(&tal_b, "placeholder").expect("write bravo TAL");
    std::fs::write(tal_a.with_extension("constraints"), "allow 192.0.2.0/24\n")
        .expect("write alpha constraints");
    std::fs::write(
        tal_b.with_extension("constraints"),
        "allow 198.51.100.0/24\n",
    )
    .expect("write bravo constraints");

    let inputs = vec![
        crate::scheduler::types::TalInputSpec::from_file_path(tal_a),
        crate::scheduler::types::TalInputSpec::from_file_path(tal_b),
    ];
    let loaded = TaConstraintsByTal::load_for_tals(&inputs, &[]).expect("load constraints");
    let alpha = loaded.shared_for_tal("alpha").expect("alpha snapshot");
    let bravo = loaded.shared_for_tal("bravo").expect("bravo snapshot");
    assert!(!std::sync::Arc::ptr_eq(&alpha, &bravo));
    assert_ne!(alpha.as_ref(), bravo.as_ref());
}

#[test]
fn generated_large_ipv4_constraints_are_parseable_from_file() {
    let rules = non_adjacent_ipv4_deny_rules(383);
    let temp = tempfile::tempdir().expect("tempdir");
    let path = temp.path().join("large.constraints");
    std::fs::write(&path, format!("allow 0.0.0.0/0\n{rules}")).expect("write constraints");
    let constraints = TaConstraints::from_file(&path).expect("parse generated constraints");
    assert_eq!(constraints.allow_v4.len(), 1);
    assert_eq!(constraints.deny_v4.len(), 383);
    assert!(constraints.deny_v4.uses_tree());
}

#[test]
fn generated_very_large_ipv4_constraints_use_interval_tree() {
    let rules = non_adjacent_ipv4_deny_rules(1825);
    let constraints = parse(&format!("allow 0.0.0.0/0\n{rules}"));
    assert_eq!(constraints.allow_v4.len(), 1);
    assert_eq!(constraints.deny_v4.len(), 1825);
    assert!(constraints.deny_v4.uses_tree());
    assert!(!constraints.allow_v4.uses_tree());
    assert!(constraints.warnings.is_empty());
}

#[test]
fn cache_fingerprint_tracks_normalized_policy_not_source_path_or_formatting() {
    let first = TaConstraints::parse("first".into(), "allow 192.0.2.0/24\nallow 64496\n").unwrap();
    let same = TaConstraints::parse(
        "second".into(),
        "# same policy\nallow 64496\nallow 192.0.2.0/24\n",
    )
    .unwrap();
    let changed =
        TaConstraints::parse("first".into(), "allow 192.0.2.0/24\nallow 64497\n").unwrap();
    assert_eq!(first.cache_fingerprint(), same.cache_fingerprint());
    assert_ne!(first.cache_fingerprint(), changed.cache_fingerprint());
}
