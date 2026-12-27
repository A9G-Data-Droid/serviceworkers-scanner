use base64::Engine as _;
use oxc_allocator::Allocator;
use oxc_ast::ast::*;
use oxc_ast::builder::AstBuilder;
use oxc_ast_visit::{walk_mut, Visit, VisitMut};
use oxc_codegen::Codegen;
use oxc_parser::Parser;
use oxc_span::{SourceType, SPAN};
use std::collections::{HashMap, HashSet};

/// Pure-static Rust OXC AST deobfuscator — ZERO JavaScript execution!
///
/// Iterative passes perform:
///   1. Automatic `\xNN` / `\uNNNN` / `\u{...}` string escape decoding (OXC parser + codegen)
///   2. Constant string concatenation (`"ev" + "al"` -> `"eval"`) & numeric arithmetic folding
///   3. Pure-Rust static evaluation of `atob("...")` and `String.fromCharCode(...)`
///   4. Constant unary boolean folding (`!0` -> `true`, `!1` -> `false`)
///   5. Immutable string variable & string-array index inlining (`const _0x1 = ["eval"]; _0x1[0]` -> `"eval"`)
///   6. Computed property normalization (`globalThis["eval"]` -> `globalThis.eval`)
pub fn deobfuscate_js(code: &str) -> (String, bool) {
    if code.trim().is_empty() || code.len() > 2 * 1024 * 1024 {
        return (code.to_string(), false);
    }

    let mut current = code.to_string();
    let mut changed_any = false;

    for _pass in 0..5 {
        let (emitted, mutated) = {
            let allocator = Allocator::default();
            let mut parsed = Parser::new(&allocator, &current, SourceType::mjs()).parse();
            if !parsed.diagnostics.is_empty() {
                let script_parsed = Parser::new(&allocator, &current, SourceType::script()).parse();
                if script_parsed.diagnostics.len() < parsed.diagnostics.len() {
                    parsed = script_parsed;
                }
            }
            if parsed.program.is_empty() && !parsed.diagnostics.is_empty() {
                break;
            }

            // First collect immutable string constants & constant string arrays (skipping any reassigned bindings)
            let mut collector = ConstCollector::default();
            collector.visit_program(&parsed.program);

            // Mutate AST in place with OXC AstBuilder
            let mut folder = StaticFolder {
                allocator: &allocator,
                ast: AstBuilder::from_program(&allocator, &parsed.program),
                strings: collector.strings,
                arrays: collector.arrays,
                mutated: collector.had_escaped_literal,
            };
            folder.visit_program(&mut parsed.program);

            let out = Codegen::new().build(&parsed.program).code;
            (out, folder.mutated)
        };

        if emitted.trim() != current.trim() {
            changed_any = true;
            current = emitted;
            if !mutated {
                break;
            }
        } else {
            break;
        }
    }

    let final_changed = changed_any && current.trim() != code.trim();
    (current, final_changed)
}

#[derive(Default)]
struct ConstCollector {
    strings: HashMap<String, String>,
    arrays: HashMap<String, Vec<String>>,
    reassigned: HashSet<String>,
    had_escaped_literal: bool,
}

impl<'a> Visit<'a> for ConstCollector {
    fn visit_string_literal(&mut self, lit: &StringLiteral<'a>) {
        if let Some(raw) = &lit.raw {
            if raw.contains("\\x") || raw.contains("\\u") {
                self.had_escaped_literal = true;
            }
        }
    }

    fn visit_assignment_expression(&mut self, expr: &AssignmentExpression<'a>) {
        if let AssignmentTarget::AssignmentTargetIdentifier(id) = &expr.left {
            let name = id.name.as_str().to_string();
            self.reassigned.insert(name.clone());
            self.strings.remove(&name);
            self.arrays.remove(&name);
        }
        oxc_ast_visit::walk::walk_assignment_expression(self, expr);
    }

    fn visit_variable_declarator(&mut self, decl: &VariableDeclarator<'a>) {
        if let BindingPattern::BindingIdentifier(id) = &decl.id {
            let name = id.name.as_str().to_string();
            if !self.reassigned.contains(&name) {
                if let Some(init) = &decl.init {
                    match init {
                        Expression::StringLiteral(s) => {
                            if let Some(val) = s.value.as_str() {
                                self.strings.insert(name, val.to_string());
                            }
                        }
                        Expression::ArrayExpression(arr) => {
                            let mut elems = Vec::with_capacity(arr.elements.len());
                            let mut all_strings = !arr.elements.is_empty();
                            for el in &arr.elements {
                                match el {
                                    ArrayExpressionElement::StringLiteral(s) => {
                                        if let Some(val) = s.value.as_str() {
                                            elems.push(val.to_string());
                                        } else {
                                            all_strings = false;
                                            break;
                                        }
                                    }
                                    _ => {
                                        all_strings = false;
                                        break;
                                    }
                                }
                            }
                            if all_strings {
                                self.arrays.insert(name, elems);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        oxc_ast_visit::walk::walk_variable_declarator(self, decl);
    }
}

struct StaticFolder<'a> {
    allocator: &'a Allocator,
    ast: AstBuilder<'a>,
    strings: HashMap<String, String>,
    arrays: HashMap<String, Vec<String>>,
    mutated: bool,
}

fn is_valid_js_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

impl<'a> StaticFolder<'a> {
    fn eval_string_expr(&self, expr: &Expression<'a>) -> Option<String> {
        match expr {
            Expression::StringLiteral(s) => Some(s.value.as_str()?.to_string()),
            Expression::TemplateLiteral(t) if t.expressions.is_empty() => {
                let mut out = String::new();
                for q in &t.quasis {
                    if let Some(cooked) = &q.value.cooked {
                        out.push_str(cooked.as_str()?);
                    } else {
                        out.push_str(q.value.raw.as_str());
                    }
                }
                Some(out)
            }
            Expression::BinaryExpression(bin) if bin.operator == BinaryOperator::Addition => {
                let l = self.eval_string_expr(&bin.left)?;
                let r = self.eval_string_expr(&bin.right)?;
                Some(format!("{l}{r}"))
            }
            Expression::Identifier(id) => self.strings.get(id.name.as_str()).cloned(),
            Expression::ComputedMemberExpression(mem) => {
                if let Expression::Identifier(obj) = &mem.object {
                    if let Expression::NumericLiteral(idx) = &mem.expression {
                        let i = idx.value as usize;
                        if (i as f64 - idx.value).abs() < f64::EPSILON {
                            return self.arrays.get(obj.name.as_str()).and_then(|v| v.get(i)).cloned();
                        }
                    }
                }
                None
            }
            _ => None,
        }
    }

    fn eval_number_expr(&self, expr: &Expression<'a>) -> Option<f64> {
        match expr {
            Expression::NumericLiteral(n) => Some(n.value),
            Expression::UnaryExpression(u) if u.operator == UnaryOperator::UnaryNegation => {
                Some(-self.eval_number_expr(&u.argument)?)
            }
            Expression::UnaryExpression(u) if u.operator == UnaryOperator::UnaryPlus => {
                self.eval_number_expr(&u.argument)
            }
            Expression::BinaryExpression(bin) => {
                let l = self.eval_number_expr(&bin.left)?;
                let r = self.eval_number_expr(&bin.right)?;
                match bin.operator {
                    BinaryOperator::Addition => Some(l + r),
                    BinaryOperator::Subtraction => Some(l - r),
                    BinaryOperator::Multiplication => Some(l * r),
                    BinaryOperator::Division if r != 0.0 => Some(l / r),
                    BinaryOperator::BitwiseXOR => Some(((l as i64) ^ (r as i64)) as f64),
                    BinaryOperator::BitwiseAnd => Some(((l as i64) & (r as i64)) as f64),
                    BinaryOperator::BitwiseOR => Some(((l as i64) | (r as i64)) as f64),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn make_string_literal(&self, s: &str) -> Expression<'a> {
        let allocated = self.allocator.alloc_str(s);
        Expression::new_string_literal(SPAN, allocated, None, &self.ast)
    }

    fn try_fold_call(&self, call: &CallExpression<'a>) -> Option<String> {
        // 1. atob("...")
        let is_atob = match &call.callee {
            Expression::Identifier(id) => id.name.as_str() == "atob",
            Expression::StaticMemberExpression(m) => m.property.name.as_str() == "atob",
            _ => false,
        };
        if is_atob && call.arguments.len() == 1 {
            if let Some(arg_expr) = call.arguments[0].as_expression() {
                if let Some(b64) = self.eval_string_expr(arg_expr) {
                    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
                        if let Ok(decoded) = String::from_utf8(bytes) {
                            return Some(decoded);
                        }
                    }
                }
            }
        }

        // 2. String.fromCharCode(101, 118, 97, 108)
        let is_from_char_code = match &call.callee {
            Expression::StaticMemberExpression(m) => {
                matches!(&m.object, Expression::Identifier(id) if id.name.as_str() == "String")
                    && m.property.name.as_str() == "fromCharCode"
            }
            _ => false,
        };
        if is_from_char_code && !call.arguments.is_empty() && call.arguments.len() <= 2048 {
            let mut out = String::with_capacity(call.arguments.len());
            for arg in &call.arguments {
                let expr = arg.as_expression()?;
                let num = self.eval_number_expr(expr)?;
                let cp = num as u32;
                let ch = char::from_u32(cp)?;
                out.push(ch);
            }
            return Some(out);
        }

        None
    }
}

impl<'a> VisitMut<'a> for StaticFolder<'a> {
    fn visit_string_literal(&mut self, lit: &mut StringLiteral<'a>) {
        // Clear `raw` so oxc_codegen emits the decoded UTF-8 string instead of raw \xNN / \uNNNN escapes!
        if let Some(raw) = &lit.raw {
            if raw.contains("\\x") || raw.contains("\\u") {
                lit.raw = None;
                self.mutated = true;
            }
        }
    }

    fn visit_expression(&mut self, expr: &mut Expression<'a>) {
        // Bottom-up folding: simplify children first
        walk_mut::walk_expression(self, expr);

        // 1. Fold binary string concatenation & numeric arithmetic
        if let Expression::BinaryExpression(bin) = expr {
            if bin.operator == BinaryOperator::Addition {
                if let (Some(l), Some(r)) = (
                    self.eval_string_expr(&bin.left),
                    self.eval_string_expr(&bin.right),
                ) {
                    *expr = self.make_string_literal(&format!("{l}{r}"));
                    self.mutated = true;
                    return;
                }
            }
            if let Some(num) = self.eval_number_expr(expr) {
                if num.is_finite() {
                    *expr = Expression::new_numeric_literal(SPAN, num, None, &self.ast);
                    self.mutated = true;
                    return;
                }
            }
        }

        // 2. Fold !0 -> true, !1 -> false
        if let Expression::UnaryExpression(u) = expr {
            if u.operator == UnaryOperator::LogicalNot {
                if let Expression::NumericLiteral(n) = &u.argument {
                    *expr = Expression::new_boolean_literal(SPAN, n.value == 0.0, &self.ast);
                    self.mutated = true;
                    return;
                }
            }
        }

        // 3. Fold static atob("...") and String.fromCharCode(...)
        if let Expression::CallExpression(call) = expr {
            if let Some(decoded) = self.try_fold_call(call) {
                *expr = self.make_string_literal(&decoded);
                self.mutated = true;
                return;
            }
        }

        // 4. Inline constant string array lookups (`_0x1a2b[0]` -> `"eval"`)
        //    and normalize computed member access (`globalThis["eval"]` -> `globalThis.eval`)
        if let Expression::ComputedMemberExpression(mem) = expr {
            if let Expression::Identifier(obj) = &mem.object {
                if let Expression::NumericLiteral(idx) = &mem.expression {
                    let i = idx.value as usize;
                    if (i as f64 - idx.value).abs() < f64::EPSILON {
                        if let Some(val) = self.arrays.get(obj.name.as_str()).and_then(|v| v.get(i)) {
                            *expr = self.make_string_literal(val);
                            self.mutated = true;
                            return;
                        }
                    }
                }
            }
            if let Expression::StringLiteral(prop_lit) = &mem.expression {
                if let Some(prop_str) = prop_lit.value.as_str() {
                    if is_valid_js_identifier(prop_str) {
                        let dummy = Expression::new_null_literal(SPAN, &self.ast);
                        let obj = std::mem::replace(&mut mem.object, dummy);
                        let prop_name = self.allocator.alloc_str(prop_str);
                        let prop = IdentifierName::new(SPAN, prop_name, &self.ast);
                        let optional = mem.optional;
                        *expr = Expression::new_static_member_expression(
                            SPAN,
                            obj,
                            prop,
                            optional,
                            &self.ast,
                        );
                        self.mutated = true;
                    }
                }
            }
        }
    }
}
