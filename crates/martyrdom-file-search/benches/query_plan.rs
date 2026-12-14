use std::hint::black_box;
use std::time::Instant;

use martyrdom_file_search::{
    FileField, FileRule, FileSort, Operator, PlanInput, RuleMode, SortDirection, SortField, plan,
};

fn main() {
    let rules = (0..64)
        .map(|index| FileRule {
            id: format!("rule-{index}"),
            mode: match index % 3 {
                0 => RuleMode::All,
                1 => RuleMode::Any,
                _ => RuleMode::Exclude,
            },
            field: FileField::Path,
            operator: Operator::Glob,
            value: format!("*/evidence/{index}/*.pdf"),
            value_to: None,
            case_sensitive: false,
            hash_algorithm: None,
        })
        .collect();
    let input = PlanInput {
        rules,
        sort: FileSort {
            field: SortField::Modified,
            direction: SortDirection::Desc,
        },
        page_size: Some(250),
        cursor: None,
        watermark: None,
    };
    let iterations = 10_000;
    let started = Instant::now();
    for _ in 0..iterations {
        black_box(plan(black_box(input.clone())).unwrap());
    }
    let elapsed = started.elapsed();
    println!(
        "planned {iterations} bounded 64-rule queries in {elapsed:?} ({:?}/plan)",
        elapsed / iterations
    );
}
