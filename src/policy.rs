use serde_json::{json, Value};
use std::collections::BTreeMap;
use syn::visit::{self, Visit};

#[derive(Default)]
pub struct Checks {
    pub long_lines: bool,
    pub long_functions: bool,
    pub ignored_tests: bool,
    pub empty_tests: bool,
}

#[derive(Default)]
pub struct Scan {
    pub hits: Vec<Value>,
    pub observations: Vec<Value>,
    pub features: BTreeMap<usize, Vec<&'static str>>,
}

impl Scan {
    pub fn function_length(&mut self, first: usize, last: usize) {
        if last >= first + 100 {
            self.observations
                .push(json!({"rule":"long_function","line":first,"end_line":last}));
        }
    }
}

struct Policy<'a> {
    scan: Scan,
    checks: &'a Checks,
    test: bool,
}
impl Policy<'_> {
    fn feature(&mut self, name: &'static str, span: proc_macro2::Span) {
        self.scan
            .features
            .entry(span.start().line)
            .or_default()
            .push(name);
    }
    fn record(&mut self, rule: &'static str, span: proc_macro2::Span) {
        self.feature(rule, span);
        let mut hit = json!({"rule":rule,"line":span.start().line});
        if self.test {
            hit["test_only"] = json!(true);
        }
        self.scan.hits.push(hit);
    }
}

fn test_only(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("cfg")
            && a.parse_args::<syn::Ident>()
                .is_ok_and(|ident| ident == "test")
    })
}

impl<'ast> Visit<'ast> for Policy<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        let outer = self.test;
        self.test |= test_only(&node.attrs);
        visit::visit_item_mod(self, node);
        self.test = outer;
    }
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let outer = self.test;
        let is_test = node.attrs.iter().any(|a| a.path().is_ident("test"));
        self.test |= is_test || test_only(&node.attrs);
        let span = node.sig.ident.span();
        self.feature(
            if self.test {
                "test function"
            } else {
                "function"
            },
            span,
        );
        if is_test {
            let mut observe = |rule| {
                self.scan
                    .observations
                    .push(json!({"rule":rule,"line":span.start().line}))
            };
            if self.checks.ignored_tests && node.attrs.iter().any(|a| a.path().is_ident("ignore")) {
                observe("ignored_test");
            }
            if self.checks.empty_tests && node.block.stmts.is_empty() {
                observe("empty_test");
            }
        }
        if self.checks.long_functions {
            self.scan.function_length(
                node.sig.fn_token.span.start().line,
                node.block.brace_token.span.close().end().line,
            );
        }
        visit::visit_item_fn(self, node);
        self.test = outer;
    }
    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.feature("method", node.sig.ident.span());
        if self.checks.long_functions {
            self.scan.function_length(
                node.sig.fn_token.span.start().line,
                node.block.brace_token.span.close().end().line,
            );
        }
        visit::visit_impl_item_fn(self, node);
    }
    fn visit_expr_try(&mut self, node: &'ast syn::ExprTry) {
        self.feature("error propagation", node.question_token.span);
        visit::visit_expr_try(self, node);
    }
    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        self.feature("pattern match", node.match_token.span);
        visit::visit_expr_match(self, node);
    }
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if node.method == "unwrap" || node.method == "expect" {
            self.record("unwrap_or_expect_method", node.method.span());
        }
        visit::visit_expr_method_call(self, node);
    }
    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if let Some(segment) = node.path.segments.last() {
            if segment.ident == "dbg" {
                self.record("dbg_macro", segment.ident.span());
            } else if matches!(
                segment.ident.to_string().as_str(),
                "assert" | "assert_eq" | "assert_ne"
            ) {
                self.feature("assertion", segment.ident.span());
            }
        }
        visit::visit_macro(self, node);
    }
    fn visit_expr_unsafe(&mut self, node: &'ast syn::ExprUnsafe) {
        self.record("unsafe_block", node.unsafe_token.span);
        visit::visit_expr_unsafe(self, node);
    }
}

pub fn scan(source: &str, checks: &Checks) -> Result<Scan, String> {
    let file = syn::parse_file(source).map_err(|e| e.to_string())?;
    let mut policy = Policy {
        scan: Scan::default(),
        checks,
        test: test_only(&file.attrs),
    };
    policy.visit_file(&file);
    Ok(policy.scan)
}
#[cfg(test)]
pub fn review(source: &str) -> Result<Vec<Value>, String> {
    Ok(scan(source, &Checks::default())?.hits)
}
