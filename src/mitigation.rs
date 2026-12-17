// Templates for the local policy checks. Keep source text out of reports by default.
use serde_json::{json, Value};

pub fn catalog() -> Value {
    json!({
        "dbg_macro":{
            "title":"Debug output",
            "detail":"dbg! writes a value to standard error. In a tutorial or test that can be intentional. If the output is unnecessary, preserve the expression and remove only the debug wrapper.",
            "before":"fn count(items: &[u8]) -> usize {\n    dbg!(items.len())\n}",
            "after":"fn count(items: &[u8]) -> usize {\n    items.len()\n}",
            "verify":"Check that the return value and side effects are unchanged. Capture stderr in a regression test and confirm the unwanted output is gone."
        },
        "unwrap_or_expect_method":{
            "title":"Unchecked return value",
            "detail":"An unwrap or expect call can panic on a missing value or error. Check the type and whether failure is possible. For a fallible operation, consider returning the error to the caller.",
            "before":"fn parse_count(text: &str) -> usize {\n    text.parse::<usize>().unwrap()\n}",
            "after":"fn parse_count(text: &str) -> Result<usize, std::num::ParseIntError> {\n    text.parse::<usize>()\n}",
            "verify":"Update callers for the changed return type. Test a valid count and a nonnumeric value. Keep intentional assertions in tests when they communicate a required invariant."
        },
        "unsafe_block":{
            "title":"Unsafe block",
            "detail":"Confirm the block needs unsafe operations and that its safety requirements are documented. Where a safe API implements the same behavior, prefer it. The example applies only to selecting the first element.",
            "before":"fn first(items: &[u8]) -> u8 {\n    assert!(!items.is_empty());\n    unsafe { *items.get_unchecked(0) }\n}",
            "after":"fn first(items: &[u8]) -> Option<u8> {\n    items.first().copied()\n}",
            "verify":"This example changes the empty-input behavior. Update callers and test empty and nonempty slices. If no safe equivalent exists, review the invariant with a maintainer."
        }
    })
}
